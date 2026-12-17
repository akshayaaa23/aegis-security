"""Standalone zero-dependency HTTP server for AEGIS (useful when running without Postgres/Redis)."""
from __future__ import annotations

import argparse
import json
import mimetypes
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from faraday.server.aegis.service import AegisPermissionError, AegisService
from faraday.server.aegis.safety import aegis_scanning_enabled
from faraday.server.aegis.storage import AegisStore

SERVER_DIR = Path(__file__).resolve().parent.parent
TEMPLATE_PATH = SERVER_DIR / 'templates' / 'aegis.html'
STATIC_DIR = SERVER_DIR / 'statics' / 'aegis'


def make_handler(service: AegisService, demo_workspace_dir: Path):
    class AegisHandler(BaseHTTPRequestHandler):
        server_version = 'AEGIS/1.0'

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_json(self, payload: dict, status: int = 200) -> None:
            data = json.dumps(payload).encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            self.wfile.write(data)

        def _send_file(self, path: Path, content_type: str | None = None) -> None:
            if not path.is_file():
                self._send_json({'error': f'Not found: {path.name}'}, 404)
                return
            data = path.read_bytes()
            ctype = content_type or mimetypes.guess_type(str(path))[0] or 'application/octet-stream'
            self.send_response(200)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self) -> dict:
            length = int(self.headers.get('Content-Length', '0') or '0')
            if length <= 0:
                return {}
            raw = self.rfile.read(length).decode('utf-8', errors='ignore')
            try:
                return json.loads(raw) if raw else {}
            except ValueError as exc:
                raise ValueError(f'Invalid JSON body: {exc}') from exc

        def _actor(self) -> tuple[str, list[str]]:
            actor = self.headers.get('X-AEGIS-User', 'admin').strip() or 'admin'
            role_hdr = self.headers.get('X-AEGIS-Role', 'admin').strip() or 'admin'
            return actor, [r.strip() for r in role_hdr.split(',') if r.strip()]

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            workspace = (qs.get('workspace') or [None])[0]

            try:
                if path in ('/', '/aegis', '/aegis/'):
                    self._send_file(TEMPLATE_PATH, 'text/html; charset=utf-8')
                elif path.startswith('/aegis/static/'):
                    rel = path.removeprefix('/aegis/static/').lstrip('/')
                    target = (STATIC_DIR / rel).resolve()
                    if STATIC_DIR.resolve() not in target.parents:
                        self._send_json({'error': 'Forbidden'}, 403)
                        return
                    self._send_file(target)
                elif path == '/_api/v3/aegis/dashboard':
                    self._send_json(service.get_dashboard(workspace=workspace))
                elif path == '/_api/v3/aegis/scans':
                    self._send_json({'scans': service.store.list_scans(workspace=workspace)})
                elif path == '/_api/v3/aegis/findings':
                    status = (qs.get('status') or [None])[0]
                    self._send_json({'findings': service.list_findings(workspace=workspace, status=status)})
                elif path == '/_api/v3/aegis/remediations':
                    self._send_json({'remediations': service.store.list_remediations(workspace=workspace)})
                elif path == '/_api/v3/aegis/audit':
                    actor, roles = self._actor()
                    service._require_role(roles, 'audit:read', actor=actor)
                    limit = int((qs.get('limit') or ['100'])[0])
                    self._send_json(service.store.list_audit_logs(limit=limit))
                elif path == '/_api/v3/aegis/export/sarif':
                    self._send_json(service.store.export_sarif(workspace=workspace))
                else:
                    self._send_json({'error': f'Not found: {path}'}, HTTPStatus.NOT_FOUND)
            except AegisPermissionError as exc:
                self._send_json({'error': str(exc)}, 403)
            except (KeyError, ValueError) as exc:
                self._send_json({'error': str(exc)}, 400)

        def do_POST(self) -> None:  # noqa: N802
            self._handle_mutation()

        def do_PUT(self) -> None:  # noqa: N802
            self._handle_mutation()

        def do_PATCH(self) -> None:  # noqa: N802
            self._handle_mutation()

        def _handle_mutation(self) -> None:
            path = urlparse(self.path).path
            actor, roles = self._actor()
            try:
                body = self._read_json()
                if path == '/_api/v3/aegis/scans':
                    if not aegis_scanning_enabled():
                        self._send_json({'error': 'Scan execution is disabled on this deployment.'}, 503)
                        return
                    res = service.run_unified_scan(
                        workspace=body.get('workspace') or 'default',
                        project_path=body.get('project_path'),
                        web_url=body.get('web_url'),
                        network_host=body.get('network_host'),
                        network_ports=body.get('network_ports'),
                        external_payload=body.get('external_payload'),
                        asset_context=body.get('asset_context'),
                        actor=actor,
                        roles=roles,
                        sync_faraday=False,
                    )
                    self._send_json(res, 201)
                elif path == '/_api/v3/aegis/demo':
                    res = service.seed_demo_sandbox(demo_workspace_dir, workspace=body.get('workspace') or 'aegis-demo')
                    self._send_json(res, 201)
                elif path == '/_api/v3/aegis/assets/context':
                    if not body.get('asset_key'):
                        raise ValueError('asset_key is required')
                    self._send_json(service.set_asset_context(body['asset_key'], body, actor=actor, roles=roles))
                elif path == '/_api/v3/aegis/nlq':
                    q = body.get('question') or ''
                    if not q.strip():
                        raise ValueError('question is required')
                    self._send_json(service.query_nlq(q, workspace=body.get('workspace') or None, actor=actor, roles=roles))
                elif path.startswith('/_api/v3/aegis/findings/') and path.endswith('/triage'):
                    fid = path.split('/')[5]
                    self._send_json(service.triage_finding(
                        fid,
                        status=body.get('status'),
                        confirmed=body.get('confirmed'),
                        false_positive=body.get('false_positive'),
                        actor=actor,
                        roles=roles,
                    ))
                elif path.startswith('/_api/v3/aegis/findings/') and path.endswith('/remediate'):
                    fid = path.split('/')[5]
                    self._send_json(service.propose_remediation(
                        fid, project_root=body.get('project_root'), actor=actor, roles=roles
                    ), 201)
                elif path.startswith('/_api/v3/aegis/remediations/'):
                    parts = path.split('/')
                    rem_id, action = parts[5], parts[6]
                    if action == 'approve':
                        res = service.approve_remediation(
                            rem_id, actor=actor, roles=roles, enforce_separation=bool(body.get('enforce_separation', False))
                        )
                    elif action == 'reject':
                        res = service.reject_remediation(rem_id, actor=actor, roles=roles)
                    elif action == 'apply':
                        res = service.apply_remediation(rem_id, actor=actor, roles=roles)
                    elif action == 'verify':
                        if not aegis_scanning_enabled():
                            self._send_json({'error': 'Rescan-based verification is disabled on this deployment.'}, 503)
                            return
                        res = service.verify_remediation(rem_id, actor=actor, roles=roles)
                    elif action == 'rollback':
                        res = service.rollback_remediation(rem_id, actor=actor, roles=roles)
                    else:
                        self._send_json({'error': f'Unknown action {action}'}, 404)
                        return
                    self._send_json(res)
                else:
                    self._send_json({'error': f'Not found: {path}'}, 404)
            except AegisPermissionError as exc:
                self._send_json({'error': str(exc)}, 403)
            except KeyError as exc:
                self._send_json({'error': str(exc)}, 404)
            except ValueError as exc:
                self._send_json({'error': str(exc)}, 400)

    return AegisHandler


def serve(host: str = '127.0.0.1', port: int = 5986, db_path: str | None = None) -> None:
    store = AegisStore(db_path=db_path)
    service = AegisService(store=store)
    demo_dir = store.db_path.parent / 'aegis_demo_workspace'
    httpd = ThreadingHTTPServer((host, port), make_handler(service, demo_dir))
    print(f'AEGIS Standalone Server running at http://{host}:{port}/aegis')
    httpd.serve_forever()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Run AEGIS Standalone Vulnerability Management Server')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=5986)
    parser.add_argument('--db', default=None)
    args = parser.parse_args()
    serve(host=args.host, port=args.port, db_path=args.db)
