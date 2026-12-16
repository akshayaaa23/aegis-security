"""PostgreSQL & SQLite persistence, SHA-256 hash-chained audit log, Faraday DB sync, and SARIF 2.1.0 export."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
except ImportError:  # pragma: no cover - optional when running standalone without psycopg2
    psycopg2 = None
    RealDictCursor = None

from faraday.server.aegis.intelligence import AssetContext, benchmark_against_cvss, compute_aegis_risk


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def default_db_path() -> Path:
    env_path = os.getenv('AEGIS_DB_PATH')
    if env_path:
        return Path(env_path)
    faraday_home = os.getenv('FARADAY_HOME')
    base = Path(faraday_home) if faraday_home else Path.home()
    return base / '.faraday' / 'aegis.db'


def default_pg_url() -> str | None:
    raw = (os.getenv('AEGIS_DATABASE_URL') or os.getenv('DATABASE_URL') or '').strip()
    if not raw:
        return None
    if raw.startswith('postgresql+psycopg2://'):
        return 'postgresql://' + raw[len('postgresql+psycopg2://'):]
    if raw.startswith('postgres://'):
        return 'postgresql://' + raw[len('postgres://'):]
    if raw.startswith('postgresql://'):
        return raw
    return None


class _PgCompatConnection:
    """Thin wrapper over psycopg2 connection accepting SQLite-style '?' placeholders."""

    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql: str, params: Any = ()):
        cur = self._conn.cursor(cursor_factory=RealDictCursor)
        cur.execute(sql.replace('?', '%s'), tuple(params or ()))
        return cur


class AegisStore:
    """Thread-safe PostgreSQL/SQLite store for AEGIS scans, findings, remediations, and audit logs."""

    def __init__(self, db_path: str | Path | None = None, *, database_url: str | None = None):
        self.pg_url = None if db_path is not None else (database_url or default_pg_url())
        self._is_postgres = bool(self.pg_url and psycopg2 is not None)
        self.db_path = Path(db_path) if db_path else default_db_path()
        if not self._is_postgres:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    @contextmanager
    def _connect(self):
        if self._is_postgres:
            conn = psycopg2.connect(self.pg_url)
            try:
                yield _PgCompatConnection(conn)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        else:
            conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _init_schema(self) -> None:
        serial_pk = 'SERIAL PRIMARY KEY' if self._is_postgres else 'INTEGER PRIMARY KEY AUTOINCREMENT'
        ddl_statements = [
            """
            CREATE TABLE IF NOT EXISTS aegis_scans (
                id TEXT PRIMARY KEY,
                workspace TEXT NOT NULL,
                targets_json TEXT NOT NULL,
                status TEXT NOT NULL,
                raw_count INTEGER NOT NULL DEFAULT 0,
                deduplicated_count INTEGER NOT NULL DEFAULT 0,
                duplicates_eliminated INTEGER NOT NULL DEFAULT 0,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                completed_at TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS aegis_asset_contexts (
                asset_key TEXT PRIMARY KEY,
                internet_facing INTEGER NOT NULL DEFAULT 0,
                business_criticality TEXT NOT NULL DEFAULT 'medium',
                data_classification TEXT NOT NULL DEFAULT 'internal',
                updated_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS aegis_findings (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                workspace TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                asset TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                cves_json TEXT NOT NULL,
                cwe TEXT NOT NULL DEFAULT '',
                cvss REAL NOT NULL DEFAULT 0,
                cvss_only_score INTEGER NOT NULL DEFAULT 0,
                epss REAL NOT NULL DEFAULT 0,
                kev INTEGER NOT NULL DEFAULT 0,
                aegis_score INTEGER NOT NULL DEFAULT 0,
                aegis_priority TEXT NOT NULL DEFAULT 'P2-Scheduled',
                internet_facing INTEGER NOT NULL DEFAULT 0,
                business_criticality TEXT NOT NULL DEFAULT 'medium',
                code_reachable INTEGER NOT NULL DEFAULT 1,
                factors_json TEXT NOT NULL,
                rationale TEXT NOT NULL,
                sources_json TEXT NOT NULL,
                corroboration_count INTEGER NOT NULL DEFAULT 1,
                duplicate_occurrences INTEGER NOT NULL DEFAULT 1,
                location TEXT NOT NULL DEFAULT '',
                package_name TEXT,
                installed_version TEXT,
                fixed_version TEXT,
                remediation_type TEXT,
                remediation_hint TEXT NOT NULL DEFAULT '',
                evidence TEXT NOT NULL DEFAULT '',
                prompt_injection_flags_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'open',
                triaged INTEGER NOT NULL DEFAULT 0,
                confirmed INTEGER NOT NULL DEFAULT 0,
                false_positive INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                resolved_at TEXT,
                verified_at TEXT,
                UNIQUE(workspace, fingerprint)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS aegis_remediations (
                id TEXT PRIMARY KEY,
                finding_id TEXT NOT NULL,
                workspace TEXT NOT NULL,
                summary TEXT NOT NULL,
                remediation_type TEXT NOT NULL,
                target_file TEXT NOT NULL DEFAULT '',
                can_auto_apply INTEGER NOT NULL DEFAULT 0,
                patch_diff TEXT NOT NULL,
                original_content TEXT,
                proposed_content TEXT,
                rollback_snapshot TEXT,
                validation_json TEXT NOT NULL,
                pr_draft_json TEXT NOT NULL,
                status TEXT NOT NULL,
                proposed_by TEXT NOT NULL,
                approved_by TEXT,
                applied_by TEXT,
                verified_by TEXT,
                verification_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                approved_at TEXT,
                applied_at TEXT,
                verified_at TEXT
            )
            """,
            f"""
            CREATE TABLE IF NOT EXISTS aegis_audit_logs (
                seq {serial_pk},
                event_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                role TEXT NOT NULL,
                action TEXT NOT NULL,
                target_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                details_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
            """,
            f"""
            CREATE TABLE IF NOT EXISTS aegis_risk_snapshots (
                id {serial_pk},
                workspace TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                avg_aegis_score REAL NOT NULL,
                open_count INTEGER NOT NULL,
                verified_count INTEGER NOT NULL,
                kev_open_count INTEGER NOT NULL
            )
            """,
        ]
        with self._lock, self._connect() as conn:
            for stmt in ddl_statements:
                conn.execute(stmt)

    def append_audit(
        self,
        *,
        actor: str,
        role: str,
        action: str,
        target_type: str,
        target_id: str,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append a SHA-256 hash-chained audit event."""
        with self._lock, self._connect() as conn:
            row = conn.execute('SELECT entry_hash FROM aegis_audit_logs ORDER BY seq DESC LIMIT 1').fetchone()
            prev_hash = row['entry_hash'] if row else '0' * 64
            event_id = uuid.uuid4().hex[:12]
            ts = _utc_now_iso()
            details_str = json.dumps(details or {}, sort_keys=True)
            basis = f'{prev_hash}|{event_id}|{ts}|{actor}|{role}|{action}|{target_type}|{target_id}|{details_str}'
            entry_hash = hashlib.sha256(basis.encode('utf-8')).hexdigest()
            conn.execute(
                """
                INSERT INTO aegis_audit_logs
                (event_id, timestamp, actor, role, action, target_type, target_id, details_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, ts, actor, role, action, target_type, target_id, details_str, prev_hash, entry_hash),
            )
            return {
                'event_id': event_id,
                'timestamp': ts,
                'actor': actor,
                'role': role,
                'action': action,
                'target_type': target_type,
                'target_id': target_id,
                'details': details or {},
                'prev_hash': prev_hash,
                'entry_hash': entry_hash,
            }

    def list_audit_logs(self, limit: int = 100) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute('SELECT * FROM aegis_audit_logs ORDER BY seq ASC').fetchall()

        chain_valid = True
        expected_prev = '0' * 64
        entries: list[dict[str, Any]] = []
        for row in rows:
            basis = (
                f"{row['prev_hash']}|{row['event_id']}|{row['timestamp']}|{row['actor']}|"
                f"{row['role']}|{row['action']}|{row['target_type']}|{row['target_id']}|{row['details_json']}"
            )
            expected_hash = hashlib.sha256(basis.encode('utf-8')).hexdigest()
            if row['prev_hash'] != expected_prev or row['entry_hash'] != expected_hash:
                chain_valid = False
            expected_prev = row['entry_hash']
            entries.append({
                'seq': row['seq'],
                'event_id': row['event_id'],
                'timestamp': row['timestamp'],
                'actor': row['actor'],
                'role': row['role'],
                'action': row['action'],
                'target_type': row['target_type'],
                'target_id': row['target_id'],
                'details': json.loads(row['details_json']),
                'prev_hash': row['prev_hash'],
                'entry_hash': row['entry_hash'],
            })

        return {
            'chain_valid': chain_valid,
            'total_entries': len(entries),
            'entries': list(reversed(entries[-limit:])),
        }

    def upsert_asset_context(self, asset_key: str, data: dict[str, Any], *, actor: str = 'system', role: str = 'admin') -> dict[str, Any]:
        ctx = AssetContext.from_dict(asset_key, data)
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO aegis_asset_contexts (asset_key, internet_facing, business_criticality, data_classification, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(asset_key) DO UPDATE SET
                    internet_facing=excluded.internet_facing,
                    business_criticality=excluded.business_criticality,
                    data_classification=excluded.data_classification,
                    updated_at=excluded.updated_at
                """,
                (ctx.asset_key, int(ctx.internet_facing), ctx.business_criticality, ctx.data_classification, now),
            )
            # Re-score existing findings for this asset immediately
            rows = conn.execute('SELECT * FROM aegis_findings WHERE asset = ?', (ctx.asset_key,)).fetchall()
            for row in rows:
                finding = self._row_to_finding(row)
                scored = compute_aegis_risk(finding, ctx)
                conn.execute(
                    """
                    UPDATE aegis_findings
                    SET aegis_score=?, aegis_priority=?, internet_facing=?, business_criticality=?,
                        factors_json=?, rationale=?, updated_at=?
                    WHERE id=?
                    """,
                    (
                        scored['aegis_score'],
                        scored['aegis_priority'],
                        int(scored['internet_facing']),
                        scored['business_criticality'],
                        json.dumps(scored['factors']),
                        scored['rationale'],
                        now,
                        finding['id'],
                    ),
                )
        self.append_audit(
            actor=actor,
            role=role,
            action='asset.context_updated',
            target_type='asset',
            target_id=ctx.asset_key,
            details={'internet_facing': ctx.internet_facing, 'business_criticality': ctx.business_criticality},
        )
        return {
            'asset_key': ctx.asset_key,
            'internet_facing': ctx.internet_facing,
            'business_criticality': ctx.business_criticality,
            'data_classification': ctx.data_classification,
        }

    def get_asset_context(self, asset_key: str) -> AssetContext:
        with self._lock, self._connect() as conn:
            row = conn.execute('SELECT * FROM aegis_asset_contexts WHERE asset_key = ?', (asset_key,)).fetchone()
        if not row:
            return AssetContext(asset_key=asset_key)
        return AssetContext(
            asset_key=row['asset_key'],
            internet_facing=bool(row['internet_facing']),
            business_criticality=row['business_criticality'],
            data_classification=row['data_classification'],
        )

    def record_scan_results(
        self,
        *,
        workspace: str,
        targets: dict[str, Any],
        deduped_findings: list[dict[str, Any]],
        dedup_stats: dict[str, int],
        asset_context_override: dict[str, Any] | None = None,
        actor: str = 'admin',
        role: str = 'admin',
    ) -> dict[str, Any]:
        scan_id = f'scan-{uuid.uuid4().hex[:10]}'
        now = _utc_now_iso()

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO aegis_scans
                (id, workspace, targets_json, status, raw_count, deduplicated_count, duplicates_eliminated, created_by, created_at, completed_at)
                VALUES (?, ?, ?, 'completed', ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    workspace,
                    json.dumps(targets),
                    dedup_stats['raw_count'],
                    dedup_stats['deduplicated_count'],
                    dedup_stats['duplicates_eliminated'],
                    actor,
                    now,
                    now,
                ),
            )

            persisted_findings: list[dict[str, Any]] = []
            for item in deduped_findings:
                ctx = (
                    AssetContext.from_dict(item['asset'], asset_context_override)
                    if asset_context_override
                    else self.get_asset_context(item['asset'])
                )
                scored = compute_aegis_risk(item, ctx)
                existing = conn.execute(
                    'SELECT * FROM aegis_findings WHERE workspace = ? AND fingerprint = ?',
                    (workspace, item['fingerprint']),
                ).fetchone()

                if existing:
                    # Re-open if previously closed/verified and detected again (regression!)
                    next_status = existing['status']
                    if existing['status'] in ('closed', 'verified') and not existing['false_positive']:
                        next_status = 're-opened'
                    finding_id = existing['id']
                    conn.execute(
                        """
                        UPDATE aegis_findings SET
                            scan_id=?, title=?, description=?, severity=?, category=?,
                            cves_json=?, cwe=?, cvss=?, cvss_only_score=?, epss=?, kev=?,
                            aegis_score=?, aegis_priority=?, internet_facing=?, business_criticality=?,
                            code_reachable=?, factors_json=?, rationale=?, sources_json=?,
                            corroboration_count=?, duplicate_occurrences=?, location=?,
                            package_name=?, installed_version=?, fixed_version=?, remediation_type=?,
                            remediation_hint=?, evidence=?, prompt_injection_flags_json=?,
                            status=?, updated_at=?
                        WHERE id=?
                        """,
                        (
                            scan_id, item['title'], item['description'], item['severity'], item['category'],
                            json.dumps(item.get('cves', [])), item.get('cwe', ''), scored['cvss'], scored['cvss_only_score'],
                            scored['epss'], int(scored['kev']), scored['aegis_score'], scored['aegis_priority'],
                            int(scored['internet_facing']), scored['business_criticality'], int(scored['code_reachable']),
                            json.dumps(scored['factors']), scored['rationale'], json.dumps(item.get('sources', [])),
                            item.get('corroboration_count', 1), item.get('duplicate_occurrences', 1),
                            item.get('location', ''), item.get('package_name'), item.get('installed_version'),
                            item.get('fixed_version'), item.get('remediation_type'), item.get('remediation_hint', ''),
                            item.get('evidence', ''), json.dumps(item.get('prompt_injection_flags', [])),
                            next_status, now, finding_id,
                        ),
                    )
                else:
                    finding_id = f'vuln-{uuid.uuid4().hex[:10]}'
                    conn.execute(
                        """
                        INSERT INTO aegis_findings (
                            id, scan_id, workspace, fingerprint, asset, title, description, severity, category,
                            cves_json, cwe, cvss, cvss_only_score, epss, kev, aegis_score, aegis_priority,
                            internet_facing, business_criticality, code_reachable, factors_json, rationale,
                            sources_json, corroboration_count, duplicate_occurrences, location, package_name,
                            installed_version, fixed_version, remediation_type, remediation_hint, evidence,
                            prompt_injection_flags_json, status, triaged, confirmed, false_positive, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', 0, 0, 0, ?, ?)
                        """,
                        (
                            finding_id, scan_id, workspace, item['fingerprint'], item['asset'], item['title'],
                            item['description'], item['severity'], item['category'],
                            json.dumps(item.get('cves', [])), item.get('cwe', ''), scored['cvss'], scored['cvss_only_score'],
                            scored['epss'], int(scored['kev']), scored['aegis_score'], scored['aegis_priority'],
                            int(scored['internet_facing']), scored['business_criticality'], int(scored['code_reachable']),
                            json.dumps(scored['factors']), scored['rationale'], json.dumps(item.get('sources', [])),
                            item.get('corroboration_count', 1), item.get('duplicate_occurrences', 1),
                            item.get('location', ''), item.get('package_name'), item.get('installed_version'),
                            item.get('fixed_version'), item.get('remediation_type'), item.get('remediation_hint', ''),
                            item.get('evidence', ''), json.dumps(item.get('prompt_injection_flags', [])), now, now,
                        ),
                    )
                row = conn.execute('SELECT * FROM aegis_findings WHERE id = ?', (finding_id,)).fetchone()
                persisted_findings.append(self._row_to_finding(row))

            self._record_risk_snapshot_tx(conn, workspace, now)

        self.append_audit(
            actor=actor,
            role=role,
            action='scan.completed',
            target_type='scan',
            target_id=scan_id,
            details={'workspace': workspace, **dedup_stats, 'targets': targets},
        )
        return {
            'scan_id': scan_id,
            'workspace': workspace,
            'created_at': now,
            **dedup_stats,
            'findings': persisted_findings,
        }

    def _record_risk_snapshot_tx(self, conn: sqlite3.Connection, workspace: str, ts: str) -> None:
        rows = conn.execute('SELECT aegis_score, status, kev FROM aegis_findings WHERE workspace = ?', (workspace,)).fetchall()
        open_rows = [r for r in rows if r['status'] in ('open', 're-opened')]
        verified_count = sum(1 for r in rows if r['status'] == 'verified')
        kev_open = sum(1 for r in open_rows if r['kev'])
        avg_score = round(sum(r['aegis_score'] for r in open_rows) / len(open_rows), 2) if open_rows else 0.0
        conn.execute(
            'INSERT INTO aegis_risk_snapshots (workspace, timestamp, avg_aegis_score, open_count, verified_count, kev_open_count) VALUES (?, ?, ?, ?, ?, ?)',
            (workspace, ts, avg_score, len(open_rows), verified_count, kev_open),
        )

    def _row_to_finding(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            'id': row['id'],
            'scan_id': row['scan_id'],
            'workspace': row['workspace'],
            'fingerprint': row['fingerprint'],
            'asset': row['asset'],
            'title': row['title'],
            'description': row['description'],
            'severity': row['severity'],
            'category': row['category'],
            'cves': json.loads(row['cves_json']),
            'cwe': row['cwe'],
            'cvss': row['cvss'],
            'cvss_only_score': row['cvss_only_score'],
            'epss': row['epss'],
            'kev': bool(row['kev']),
            'aegis_score': row['aegis_score'],
            'aegis_priority': row['aegis_priority'],
            'internet_facing': bool(row['internet_facing']),
            'business_criticality': row['business_criticality'],
            'code_reachable': bool(row['code_reachable']),
            'factors': json.loads(row['factors_json']),
            'rationale': row['rationale'],
            'sources': json.loads(row['sources_json']),
            'corroboration_count': row['corroboration_count'],
            'duplicate_occurrences': row['duplicate_occurrences'],
            'location': row['location'],
            'package_name': row['package_name'],
            'installed_version': row['installed_version'],
            'fixed_version': row['fixed_version'],
            'remediation_type': row['remediation_type'],
            'remediation_hint': row['remediation_hint'],
            'evidence': row['evidence'],
            'prompt_injection_flags': json.loads(row['prompt_injection_flags_json']),
            'status': row['status'],
            'triaged': bool(row['triaged']),
            'confirmed': bool(row['confirmed']),
            'false_positive': bool(row['false_positive']),
            'created_at': row['created_at'],
            'updated_at': row['updated_at'],
            'resolved_at': row['resolved_at'],
            'verified_at': row['verified_at'],
        }

    def _row_to_remediation(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            'id': row['id'],
            'finding_id': row['finding_id'],
            'workspace': row['workspace'],
            'summary': row['summary'],
            'remediation_type': row['remediation_type'],
            'target_file': row['target_file'],
            'can_auto_apply': bool(row['can_auto_apply']),
            'patch_diff': row['patch_diff'],
            'original_content': row['original_content'],
            'proposed_content': row['proposed_content'],
            'rollback_snapshot': row['rollback_snapshot'],
            'validation': json.loads(row['validation_json']),
            'pr_draft': json.loads(row['pr_draft_json']),
            'status': row['status'],
            'proposed_by': row['proposed_by'],
            'approved_by': row['approved_by'],
            'applied_by': row['applied_by'],
            'verified_by': row['verified_by'],
            'verification': json.loads(row['verification_json']) if row['verification_json'] else None,
            'created_at': row['created_at'],
            'updated_at': row['updated_at'],
            'approved_at': row['approved_at'],
            'applied_at': row['applied_at'],
            'verified_at': row['verified_at'],
        }

    def list_findings(self, workspace: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
        query = 'SELECT * FROM aegis_findings WHERE 1=1'
        params: list[Any] = []
        if workspace:
            query += ' AND workspace = ?'
            params.append(workspace)
        if status:
            query += ' AND status = ?'
            params.append(status)
        query += ' ORDER BY aegis_score DESC, cvss DESC'
        with self._lock, self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_finding(r) for r in rows]

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute('SELECT * FROM aegis_findings WHERE id = ?', (finding_id,)).fetchone()
        return self._row_to_finding(row) if row else None

    def update_finding_triage(
        self,
        finding_id: str,
        *,
        status: str | None = None,
        confirmed: bool | None = None,
        false_positive: bool | None = None,
        actor: str = 'admin',
        role: str = 'admin',
    ) -> dict[str, Any] | None:
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            row = conn.execute('SELECT * FROM aegis_findings WHERE id = ?', (finding_id,)).fetchone()
            if not row:
                return None
            new_fp = bool(false_positive) if false_positive is not None else bool(row['false_positive'])
            new_conf = False if new_fp else (bool(confirmed) if confirmed is not None else bool(row['confirmed']))
            new_status = 'closed' if new_fp else (status or row['status'])
            resolved_at = now if new_status in ('closed', 'verified', 'risk-accepted') else row['resolved_at']
            conn.execute(
                """
                UPDATE aegis_findings
                SET status=?, confirmed=?, false_positive=?, triaged=1, resolved_at=?, updated_at=?
                WHERE id=?
                """,
                (new_status, int(new_conf), int(new_fp), resolved_at, now, finding_id),
            )
            self._record_risk_snapshot_tx(conn, row['workspace'], now)
            updated = conn.execute('SELECT * FROM aegis_findings WHERE id = ?', (finding_id,)).fetchone()

        self.append_audit(
            actor=actor,
            role=role,
            action='finding.triaged',
            target_type='finding',
            target_id=finding_id,
            details={'status': new_status, 'confirmed': new_conf, 'false_positive': new_fp},
        )
        return self._row_to_finding(updated)

    def list_scans(self, workspace: str | None = None) -> list[dict[str, Any]]:
        query = 'SELECT * FROM aegis_scans'
        params: list[Any] = []
        if workspace:
            query += ' WHERE workspace = ?'
            params.append(workspace)
        query += ' ORDER BY created_at DESC LIMIT 50'
        with self._lock, self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [
            {
                'id': r['id'],
                'workspace': r['workspace'],
                'targets': json.loads(r['targets_json']),
                'status': r['status'],
                'raw_count': r['raw_count'],
                'deduplicated_count': r['deduplicated_count'],
                'duplicates_eliminated': r['duplicates_eliminated'],
                'created_by': r['created_by'],
                'created_at': r['created_at'],
                'completed_at': r['completed_at'],
            }
            for r in rows
        ]

    def create_remediation(self, finding: dict[str, Any], proposal: dict[str, Any], *, actor: str, role: str) -> dict[str, Any]:
        rem_id = f'rem-{uuid.uuid4().hex[:10]}'
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO aegis_remediations (
                    id, finding_id, workspace, summary, remediation_type, target_file, can_auto_apply,
                    patch_diff, original_content, proposed_content, validation_json, pr_draft_json,
                    status, proposed_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_approval', ?, ?, ?)
                """,
                (
                    rem_id,
                    finding['id'],
                    finding['workspace'],
                    proposal['summary'],
                    proposal['remediation_type'],
                    proposal['target_file'],
                    int(proposal['can_auto_apply']),
                    proposal['patch_diff'],
                    proposal.get('original_content'),
                    proposal.get('proposed_content'),
                    json.dumps(proposal['validation']),
                    json.dumps(proposal['pr_draft']),
                    actor,
                    now,
                    now,
                ),
            )
            row = conn.execute('SELECT * FROM aegis_remediations WHERE id = ?', (rem_id,)).fetchone()
        self.append_audit(
            actor=actor,
            role=role,
            action='remediation.proposed',
            target_type='remediation',
            target_id=rem_id,
            details={'finding_id': finding['id'], 'summary': proposal['summary'], 'validation_passed': proposal['validation']['passed']},
        )
        return self._row_to_remediation(row)

    def get_remediation(self, rem_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute('SELECT * FROM aegis_remediations WHERE id = ?', (rem_id,)).fetchone()
        return self._row_to_remediation(row) if row else None

    def list_remediations(self, workspace: str | None = None) -> list[dict[str, Any]]:
        query = 'SELECT * FROM aegis_remediations'
        params: list[Any] = []
        if workspace:
            query += ' WHERE workspace = ?'
            params.append(workspace)
        query += ' ORDER BY created_at DESC'
        with self._lock, self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_remediation(r) for r in rows]

    def transition_remediation(
        self,
        rem_id: str,
        *,
        status: str,
        actor: str,
        role: str,
        audit_action: str,
        rollback_snapshot: str | None = None,
        verification: dict[str, Any] | None = None,
        finding_status: str | None = None,
    ) -> dict[str, Any] | None:
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            row = conn.execute('SELECT * FROM aegis_remediations WHERE id = ?', (rem_id,)).fetchone()
            if not row:
                return None

            fields: dict[str, Any] = {'status': status, 'updated_at': now}
            if status == 'approved':
                fields['approved_by'] = actor
                fields['approved_at'] = now
            elif status == 'applied':
                fields['applied_by'] = actor
                fields['applied_at'] = now
                if rollback_snapshot is not None:
                    fields['rollback_snapshot'] = rollback_snapshot
            elif status == 'verified':
                fields['verified_by'] = actor
                fields['verified_at'] = now
                if verification is not None:
                    fields['verification_json'] = json.dumps(verification)
            elif status == 'rolled_back' and verification is not None:
                fields['verification_json'] = json.dumps(verification)

            set_clause = ', '.join(f'{k} = ?' for k in fields)
            conn.execute(f'UPDATE aegis_remediations SET {set_clause} WHERE id = ?', [*fields.values(), rem_id])

            if finding_status:
                extra = ', verified_at = ?, resolved_at = COALESCE(resolved_at, ?)' if finding_status == 'verified' else ''
                params = [finding_status, now] + ([now, now] if extra else []) + [row['finding_id']]
                conn.execute(
                    f'UPDATE aegis_findings SET status = ?, updated_at = ? {extra} WHERE id = ?',
                    params,
                )
                self._record_risk_snapshot_tx(conn, row['workspace'], now)

            updated = conn.execute('SELECT * FROM aegis_remediations WHERE id = ?', (rem_id,)).fetchone()

        self.append_audit(
            actor=actor,
            role=role,
            action=audit_action,
            target_type='remediation',
            target_id=rem_id,
            details={'status': status, 'finding_id': row['finding_id'], 'finding_status': finding_status},
        )
        return self._row_to_remediation(updated)

    def get_dashboard_metrics(self, workspace: str | None = None) -> dict[str, Any]:
        findings = self.list_findings(workspace=workspace)
        scans = self.list_scans(workspace=workspace)
        remediations = self.list_remediations(workspace=workspace)
        benchmark = benchmark_against_cvss(findings)

        open_findings = [f for f in findings if f['status'] in ('open', 're-opened')]
        verified_findings = [f for f in findings if f['status'] == 'verified']
        closed_findings = [f for f in findings if f['status'] in ('closed', 'verified', 'risk-accepted')]

        # MTTR in minutes across resolved/verified findings
        durations_min: list[float] = []
        for f in closed_findings:
            c_dt = _parse_iso(f['created_at'])
            r_dt = _parse_iso(f['resolved_at'] or f['verified_at'])
            if c_dt and r_dt:
                durations_min.append(max(0.1, (r_dt - c_dt).total_seconds() / 60.0))
        mttr_minutes = round(sum(durations_min) / len(durations_min), 1) if durations_min else 0.0

        total_raw = sum(s['raw_count'] for s in scans)
        total_dups_saved = sum(s['duplicates_eliminated'] for s in scans)
        dedup_pct = round((total_dups_saved / total_raw) * 100.0, 1) if total_raw else 0.0

        with self._lock, self._connect() as conn:
            snap_query = 'SELECT timestamp, avg_aegis_score, open_count, verified_count, kev_open_count FROM aegis_risk_snapshots'
            snap_params: list[Any] = []
            if workspace:
                snap_query += ' WHERE workspace = ?'
                snap_params.append(workspace)
            snap_query += ' ORDER BY id DESC LIMIT 20'
            snapshots = [dict(r) for r in reversed(conn.execute(snap_query, snap_params).fetchall())]

        priority_counts = {'P0-Immediate': 0, 'P1-Urgent': 0, 'P2-Scheduled': 0, 'P3-Low': 0}
        for f in open_findings:
            priority_counts[f['aegis_priority']] = priority_counts.get(f['aegis_priority'], 0) + 1

        pending_approvals = sum(1 for r in remediations if r['status'] == 'pending_approval')
        avg_open_risk = round(sum(f['aegis_score'] for f in open_findings) / len(open_findings), 1) if open_findings else 0.0

        return {
            'kpis': {
                'total_unique_findings': len(findings),
                'open_findings': len(open_findings),
                'verified_fixes': len(verified_findings),
                'pending_approvals': pending_approvals,
                'avg_open_aegis_risk': avg_open_risk,
                'mttr_minutes': mttr_minutes,
                'duplicates_eliminated': total_dups_saved,
                'dedup_reduction_pct': dedup_pct,
                'alert_fatigue_reduction_pct': benchmark['alert_fatigue_reduction_pct'],
                'kev_open_count': sum(1 for f in open_findings if f['kev']),
            },
            'priority_breakdown': priority_counts,
            'benchmark': benchmark,
            'risk_trend': snapshots,
            'recent_scans': scans[:8],
            'recent_remediations': remediations[:8],
        }

    def export_sarif(self, workspace: str | None = None) -> dict[str, Any]:
        """Export AEGIS findings as SARIF 2.1.0 for CI/CD and auditor consumption."""
        findings = self.list_findings(workspace=workspace)
        level_map = {'critical': 'error', 'high': 'error', 'medium': 'warning', 'low': 'note', 'informational': 'note'}
        results = []
        for f in findings:
            results.append({
                'ruleId': f['cves'][0] if f['cves'] else (f['cwe'] or f['fingerprint']),
                'level': level_map.get(f['severity'], 'warning'),
                'message': {'text': f"{f['title']} | AEGIS Score: {f['aegis_score']}/100 ({f['aegis_priority']}) | {f['rationale']}"},
                'locations': [{
                    'physicalLocation': {
                        'artifactLocation': {'uri': f['location'] or f['asset']},
                    }
                }],
                'properties': {
                    'aegis_score': f['aegis_score'],
                    'aegis_priority': f['aegis_priority'],
                    'cvss': f['cvss'],
                    'epss': f['epss'],
                    'kev': f['kev'],
                    'code_reachable': f['code_reachable'],
                    'status': f['status'],
                    'sources': f['sources'],
                },
            })
        return {
            '$schema': 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
            'version': '2.1.0',
            'runs': [{
                'tool': {
                    'driver': {
                        'name': 'AEGIS',
                        'version': '1.0.0',
                        'informationUri': 'https://faradaysec.com/',
                    }
                },
                'results': results,
            }],
        }


def sync_findings_to_faraday(workspace_name: str, findings: list[dict[str, Any]], actor: str = 'aegis') -> int:
    """Best-effort sync of AEGIS findings into Faraday's native SQLAlchemy models when Flask app is active."""
    try:
        from faraday.server.models import Command, Host, Service, Vulnerability, VulnerabilityWeb, Workspace, db
    except Exception:
        return 0

    try:
        ws = Workspace.query.filter_by(name=workspace_name).first()
        if not ws:
            return 0
        cmd = Command(
            import_source='aegis',
            tool='AEGIS Scanner',
            command='aegis-unified-scan',
            user=actor,
            start_date=datetime.utcnow(),
            end_date=datetime.utcnow(),
            workspace=ws,
        )
        db.session.add(cmd)
        synced = 0
        for item in findings:
            host = Host.query.filter_by(workspace_id=ws.id, ip=item['asset']).first()
            if not host:
                host = Host(ip=item['asset'], description='Discovered by AEGIS', workspace=ws)
                db.session.add(host)
                db.session.flush()
            service = None
            if item.get('port'):
                service = Service.query.filter_by(workspace_id=ws.id, host_id=host.id, port=int(item['port'])).first()
                if not service:
                    service = Service(
                        name=item.get('category', 'tcp'),
                        port=int(item['port']),
                        protocol=item.get('protocol') or 'tcp',
                        host=host,
                        workspace=ws,
                    )
                    db.session.add(service)
                    db.session.flush()

            vuln_cls = VulnerabilityWeb if (service and item.get('category', '').startswith('web')) else Vulnerability
            existing = Vulnerability.query.filter_by(workspace_id=ws.id, name=item['title'], host_id=host.id).first()
            if not existing:
                kwargs: dict[str, Any] = {
                    'name': item['title'],
                    'description': f"{item['description']}\n\n[AEGIS Rationale] {item['rationale']}",
                    'severity': item['severity'],
                    'resolution': item.get('remediation_hint', ''),
                    'tool': ','.join(item.get('sources', ['aegis'])),
                    'risk': int(item.get('aegis_score', 0)),
                    'epss': float(item.get('epss', 0.0)),
                    'workspace': ws,
                }
                if vuln_cls is VulnerabilityWeb and service:
                    kwargs['service'] = service
                else:
                    kwargs['host'] = host
                db.session.add(vuln_cls(**kwargs))
                synced += 1
        db.session.commit()
        return synced
    except Exception:
        try:
            db.session.rollback()
        except Exception:
            pass
        return 0
