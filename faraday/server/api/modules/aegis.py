"""Flask Blueprint exposing AEGIS Vulnerability Management APIs and the /aegis UI inside Faraday."""
from __future__ import annotations

import os

from flask import Blueprint, current_app, jsonify, render_template, request, send_from_directory
from flask_login import current_user

from faraday.server.aegis.service import AegisPermissionError, AegisService
from faraday.server.aegis.safety import aegis_scanning_enabled
from faraday.server.config import CONST_FARADAY_HOME_PATH

aegis_api = Blueprint('aegis_api', __name__)
aegis_ui = Blueprint('aegis_ui', __name__)

_AEGIS_SERVICE: AegisService | None = None


def get_aegis_service() -> AegisService:
    global _AEGIS_SERVICE  # pylint: disable=global-statement
    if _AEGIS_SERVICE is None:
        public_mode = os.getenv('AEGIS_PUBLIC_MODE', 'true').lower() in ('1', 'true', 'yes')
        _AEGIS_SERVICE = AegisService(
            allowed_scan_root=CONST_FARADAY_HOME_PATH if public_mode else None,
            block_private_targets=public_mode,
        )
    return _AEGIS_SERVICE


def _actor_context() -> tuple[str, list[str]]:
    if current_user and getattr(current_user, 'is_authenticated', False):
        username = getattr(current_user, 'username', 'admin')
        roles = [getattr(r, 'name', str(r)) for r in (getattr(current_user, 'roles', None) or [])]
        return username, (roles or ['admin'])
    return 'anonymous', ['client']


def _json_body() -> dict:
    return request.get_json(silent=True) or {}


@aegis_ui.route('/aegis')
@aegis_ui.route('/aegis/')
def aegis_index():
    return render_template('aegis.html')


@aegis_ui.route('/aegis/static/<path:filename>')
def aegis_static(filename: str):
    static_dir = current_app.root_path + '/statics/aegis'
    return send_from_directory(static_dir, filename)


@aegis_api.errorhandler(AegisPermissionError)
def _handle_perm_error(err: AegisPermissionError):
    return jsonify({'error': str(err)}), 403


@aegis_api.errorhandler(KeyError)
def _handle_not_found(err: KeyError):
    return jsonify({'error': str(err)}), 404


@aegis_api.errorhandler(ValueError)
def _handle_bad_request(err: ValueError):
    return jsonify({'error': str(err)}), 400


@aegis_api.route('/v3/aegis/dashboard', methods=['GET'])
def dashboard():
    workspace = request.args.get('workspace') or None
    return jsonify(get_aegis_service().get_dashboard(workspace=workspace))


@aegis_api.route('/v3/aegis/scans', methods=['GET'])
def list_scans():
    workspace = request.args.get('workspace') or None
    return jsonify({'scans': get_aegis_service().store.list_scans(workspace=workspace)})


@aegis_api.route('/v3/aegis/scans', methods=['POST'])
def create_scan():
    if not aegis_scanning_enabled():
        return jsonify({'error': 'Scan execution is disabled on this deployment.'}), 503
    body = _json_body()
    actor, roles = _actor_context()
    res = get_aegis_service().run_unified_scan(
        workspace=body.get('workspace') or 'default',
        project_path=body.get('project_path'),
        web_url=body.get('web_url'),
        network_host=body.get('network_host'),
        network_ports=body.get('network_ports'),
        external_payload=body.get('external_payload'),
        asset_context=body.get('asset_context'),
        actor=actor,
        roles=roles,
        sync_faraday=bool(body.get('sync_faraday', True)),
    )
    return jsonify(res), 201


@aegis_api.route('/v3/aegis/demo', methods=['POST'])
def run_demo():
    body = _json_body()
    workspace = body.get('workspace') or 'aegis-demo'
    demo_dir = CONST_FARADAY_HOME_PATH / 'aegis_demo_workspace'
    res = get_aegis_service().seed_demo_sandbox(demo_dir, workspace=workspace)
    return jsonify(res), 201


@aegis_api.route('/v3/aegis/findings', methods=['GET'])
def list_findings():
    workspace = request.args.get('workspace') or None
    status = request.args.get('status') or None
    return jsonify({'findings': get_aegis_service().list_findings(workspace=workspace, status=status)})


@aegis_api.route('/v3/aegis/findings/<finding_id>/triage', methods=['PATCH', 'POST'])
def triage_finding(finding_id: str):
    body = _json_body()
    actor, roles = _actor_context()
    updated = get_aegis_service().triage_finding(
        finding_id,
        status=body.get('status'),
        confirmed=body.get('confirmed'),
        false_positive=body.get('false_positive'),
        actor=actor,
        roles=roles,
    )
    return jsonify(updated)


@aegis_api.route('/v3/aegis/assets/context', methods=['PUT', 'POST'])
def update_asset_context():
    body = _json_body()
    asset_key = body.get('asset_key')
    if not asset_key:
        raise ValueError('asset_key is required')
    actor, roles = _actor_context()
    res = get_aegis_service().set_asset_context(asset_key, body, actor=actor, roles=roles)
    return jsonify(res)


@aegis_api.route('/v3/aegis/remediations', methods=['GET'])
def list_remediations():
    workspace = request.args.get('workspace') or None
    return jsonify({'remediations': get_aegis_service().store.list_remediations(workspace=workspace)})


@aegis_api.route('/v3/aegis/findings/<finding_id>/remediate', methods=['POST'])
def propose_remediation(finding_id: str):
    body = _json_body()
    actor, roles = _actor_context()
    rem = get_aegis_service().propose_remediation(
        finding_id,
        project_root=body.get('project_root'),
        actor=actor,
        roles=roles,
    )
    return jsonify(rem), 201


@aegis_api.route('/v3/aegis/remediations/<rem_id>/approve', methods=['POST'])
def approve_remediation(rem_id: str):
    body = _json_body()
    actor, roles = _actor_context()
    rem = get_aegis_service().approve_remediation(
        rem_id,
        actor=actor,
        roles=roles,
        enforce_separation=bool(body.get('enforce_separation', False)),
    )
    return jsonify(rem)


@aegis_api.route('/v3/aegis/remediations/<rem_id>/reject', methods=['POST'])
def reject_remediation(rem_id: str):
    actor, roles = _actor_context()
    return jsonify(get_aegis_service().reject_remediation(rem_id, actor=actor, roles=roles))


@aegis_api.route('/v3/aegis/remediations/<rem_id>/apply', methods=['POST'])
def apply_remediation(rem_id: str):
    actor, roles = _actor_context()
    return jsonify(get_aegis_service().apply_remediation(rem_id, actor=actor, roles=roles))


@aegis_api.route('/v3/aegis/remediations/<rem_id>/verify', methods=['POST'])
def verify_remediation(rem_id: str):
    if not aegis_scanning_enabled():
        return jsonify({'error': 'Rescan-based verification is disabled on this deployment.'}), 503
    actor, roles = _actor_context()
    return jsonify(get_aegis_service().verify_remediation(rem_id, actor=actor, roles=roles))


@aegis_api.route('/v3/aegis/remediations/<rem_id>/rollback', methods=['POST'])
def rollback_remediation(rem_id: str):
    actor, roles = _actor_context()
    return jsonify(get_aegis_service().rollback_remediation(rem_id, actor=actor, roles=roles))


@aegis_api.route('/v3/aegis/nlq', methods=['POST'])
def nlq_query():
    body = _json_body()
    question = body.get('question') or ''
    if not question.strip():
        raise ValueError('question is required')
    actor, roles = _actor_context()
    return jsonify(get_aegis_service().query_nlq(
        question,
        workspace=body.get('workspace') or None,
        actor=actor,
        roles=roles,
    ))


@aegis_api.route('/v3/aegis/audit', methods=['GET'])
def get_audit():
    actor, roles = _actor_context()
    get_aegis_service()._require_role(roles, 'audit:read', actor=actor)
    limit = request.args.get('limit', default=100, type=int)
    return jsonify(get_aegis_service().store.list_audit_logs(limit=limit))


@aegis_api.route('/v3/aegis/export/sarif', methods=['GET'])
def export_sarif():
    workspace = request.args.get('workspace') or None
    return jsonify(get_aegis_service().store.export_sarif(workspace=workspace))
