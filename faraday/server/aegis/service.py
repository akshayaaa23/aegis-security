"""Shared orchestration service for AEGIS API (used by both Faraday Flask and standalone mode)."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from faraday.server.aegis.nlq import answer_natural_language_query
from faraday.server.aegis.remediation import (
    apply_remediation_patch,
    generate_remediation_proposal,
    rollback_remediation_patch,
    verify_remediation_by_rescan,
)
from faraday.server.aegis.safety import check_least_privilege, validate_scan_target
from faraday.server.aegis.scanner import (
    deduplicate_findings,
    ingest_external_findings,
    scan_network_target,
    scan_project_path,
    scan_web_target,
)
from faraday.server.aegis.storage import AegisStore, sync_findings_to_faraday


class AegisPermissionError(PermissionError):
    """Raised when least-privilege RBAC denies an AEGIS operation."""


class AegisService:
    """High-level facade coordinating detection, risk scoring, remediation, verification, and audit."""

    def __init__(
        self,
        store: AegisStore | None = None,
        *,
        allowed_scan_root: str | Path | None = None,
        block_private_targets: bool | None = None,
    ):
        self.store = store or AegisStore()
        self.allowed_scan_root = allowed_scan_root
        if block_private_targets is None:
            self.block_private_targets = os.getenv('AEGIS_BLOCK_PRIVATE_TARGETS', '').lower() in ('1', 'true', 'yes')
        else:
            self.block_private_targets = block_private_targets

    def _require_role(
        self,
        roles: list[str] | str,
        action: str,
        *,
        actor: str = 'admin',
        proposer: str | None = None,
        enforce_separation: bool = False,
    ) -> str:
        ok, msg = check_least_privilege(
            roles,
            action,
            actor=actor,
            proposer=proposer,
            enforce_separation_of_duties=enforce_separation,
        )
        role_label = roles[0] if isinstance(roles, list) and roles else str(roles)
        if not ok:
            self.store.append_audit(
                actor=actor,
                role=role_label,
                action=f'access_denied.{action}',
                target_type='policy',
                target_id=action,
                details={'reason': msg},
            )
            raise AegisPermissionError(msg)
        return role_label

    def run_unified_scan(
        self,
        *,
        workspace: str = 'default',
        project_path: str | None = None,
        web_url: str | None = None,
        network_host: str | None = None,
        network_ports: list[int] | None = None,
        external_payload: dict[str, Any] | None = None,
        asset_context: dict[str, Any] | None = None,
        actor: str = 'admin',
        roles: list[str] | str = 'admin',
        sync_faraday: bool = True,
    ) -> dict[str, Any]:
        role_label = self._require_role(roles, 'scan:run', actor=actor)
        validated = validate_scan_target(
            project_path=project_path,
            web_url=web_url,
            network_host=network_host,
            allowed_root=self.allowed_scan_root,
            block_private_targets=self.block_private_targets,
        )

        raw_findings: list[dict[str, Any]] = []
        if validated.get('project_path'):
            raw_findings.extend(scan_project_path(validated['project_path']))
        if validated.get('web_url'):
            raw_findings.extend(scan_web_target(validated['web_url']))
        if validated.get('network_host'):
            raw_findings.extend(scan_network_target(validated['network_host'], ports=network_ports))
        if external_payload:
            raw_findings.extend(ingest_external_findings(external_payload, asset=workspace))

        deduped, dedup_stats = deduplicate_findings(raw_findings)
        result = self.store.record_scan_results(
            workspace=workspace,
            targets=validated,
            deduped_findings=deduped,
            dedup_stats=dedup_stats,
            asset_context_override=asset_context,
            actor=actor,
            role=role_label,
        )

        if sync_faraday and result['findings']:
            result['faraday_synced'] = sync_findings_to_faraday(workspace, result['findings'], actor=actor)
        else:
            result['faraday_synced'] = 0

        return result

    def get_dashboard(self, workspace: str | None = None) -> dict[str, Any]:
        data = self.store.get_dashboard_metrics(workspace=workspace)
        data['audit'] = self.store.list_audit_logs(limit=12)
        return data

    def list_findings(self, workspace: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
        return self.store.list_findings(workspace=workspace, status=status)

    def triage_finding(
        self,
        finding_id: str,
        *,
        status: str | None = None,
        confirmed: bool | None = None,
        false_positive: bool | None = None,
        actor: str = 'admin',
        roles: list[str] | str = 'admin',
    ) -> dict[str, Any]:
        role_label = self._require_role(roles, 'finding:triage', actor=actor)
        updated = self.store.update_finding_triage(
            finding_id,
            status=status,
            confirmed=confirmed,
            false_positive=false_positive,
            actor=actor,
            role=role_label,
        )
        if not updated:
            raise KeyError(f'Finding "{finding_id}" not found.')
        return updated

    def set_asset_context(
        self,
        asset_key: str,
        data: dict[str, Any],
        *,
        actor: str = 'admin',
        roles: list[str] | str = 'admin',
    ) -> dict[str, Any]:
        role_label = self._require_role(roles, 'asset:configure', actor=actor)
        return self.store.upsert_asset_context(asset_key, data, actor=actor, role=role_label)

    def propose_remediation(
        self,
        finding_id: str,
        *,
        project_root: str | None = None,
        actor: str = 'admin',
        roles: list[str] | str = 'admin',
    ) -> dict[str, Any]:
        role_label = self._require_role(roles, 'remediation:propose', actor=actor)
        finding = self.store.get_finding(finding_id)
        if not finding:
            raise KeyError(f'Finding "{finding_id}" not found.')
        inferred_root = project_root
        if not inferred_root:
            scans = self.store.list_scans(workspace=finding['workspace'])
            for scan in scans:
                if scan['id'] == finding['scan_id'] and scan['targets'].get('project_path'):
                    inferred_root = scan['targets']['project_path']
                    break
        proposal = generate_remediation_proposal(finding, project_root=inferred_root)
        return self.store.create_remediation(finding, proposal, actor=actor, role=role_label)

    def approve_remediation(
        self,
        rem_id: str,
        *,
        actor: str = 'admin',
        roles: list[str] | str = 'admin',
        enforce_separation: bool = False,
    ) -> dict[str, Any]:
        rem = self.store.get_remediation(rem_id)
        if not rem:
            raise KeyError(f'Remediation "{rem_id}" not found.')
        role_label = self._require_role(
            roles,
            'remediation:approve',
            actor=actor,
            proposer=rem['proposed_by'],
            enforce_separation=enforce_separation,
        )
        if rem['status'] != 'pending_approval':
            raise ValueError(f'Remediation "{rem_id}" is "{rem["status"]}", expected "pending_approval".')
        return self.store.transition_remediation(
            rem_id,
            status='approved',
            actor=actor,
            role=role_label,
            audit_action='remediation.approved',
        )

    def reject_remediation(
        self,
        rem_id: str,
        *,
        actor: str = 'admin',
        roles: list[str] | str = 'admin',
    ) -> dict[str, Any]:
        rem = self.store.get_remediation(rem_id)
        if not rem:
            raise KeyError(f'Remediation "{rem_id}" not found.')
        role_label = self._require_role(roles, 'remediation:approve', actor=actor)
        return self.store.transition_remediation(
            rem_id,
            status='rejected',
            actor=actor,
            role=role_label,
            audit_action='remediation.rejected',
        )

    def apply_remediation(
        self,
        rem_id: str,
        *,
        actor: str = 'admin',
        roles: list[str] | str = 'admin',
    ) -> dict[str, Any]:
        rem = self.store.get_remediation(rem_id)
        if not rem:
            raise KeyError(f'Remediation "{rem_id}" not found.')
        role_label = self._require_role(roles, 'remediation:apply', actor=actor)
        if rem['status'] != 'approved':
            raise ValueError(f'Approval gate blocked apply: status is "{rem["status"]}", must be "approved".')
        if not rem['validation'].get('passed'):
            raise ValueError('Automated validation failed; cannot apply unvalidated patch.')

        outcome = apply_remediation_patch(rem)
        return self.store.transition_remediation(
            rem_id,
            status='applied',
            actor=actor,
            role=role_label,
            audit_action='remediation.applied',
            rollback_snapshot=outcome.get('rollback_snapshot'),
            finding_status='closed',
        )

    def verify_remediation(
        self,
        rem_id: str,
        *,
        actor: str = 'admin',
        roles: list[str] | str = 'admin',
    ) -> dict[str, Any]:
        rem = self.store.get_remediation(rem_id)
        if not rem:
            raise KeyError(f'Remediation "{rem_id}" not found.')
        role_label = self._require_role(roles, 'remediation:verify', actor=actor)
        if rem['status'] != 'applied':
            raise ValueError(f'Cannot verify remediation in status "{rem["status"]}". Apply it first.')
        finding = self.store.get_finding(rem['finding_id'])
        if not finding:
            raise KeyError(f'Finding "{rem["finding_id"]}" not found.')

        verification = verify_remediation_by_rescan(finding, rem)
        if verification['verified']:
            return self.store.transition_remediation(
                rem_id,
                status='verified',
                actor=actor,
                role=role_label,
                audit_action='remediation.verified',
                verification=verification,
                finding_status='verified',
            )

        # Closed-loop safety: rescan detected vulnerability still present -> auto-rollback & reopen
        rollback_remediation_patch(rem)
        return self.store.transition_remediation(
            rem_id,
            status='rolled_back',
            actor=actor,
            role=role_label,
            audit_action='remediation.auto_rolled_back',
            verification=verification,
            finding_status='re-opened',
        )

    def rollback_remediation(
        self,
        rem_id: str,
        *,
        actor: str = 'admin',
        roles: list[str] | str = 'admin',
    ) -> dict[str, Any]:
        rem = self.store.get_remediation(rem_id)
        if not rem:
            raise KeyError(f'Remediation "{rem_id}" not found.')
        role_label = self._require_role(roles, 'remediation:rollback', actor=actor)
        outcome = rollback_remediation_patch(rem)
        return self.store.transition_remediation(
            rem_id,
            status='rolled_back',
            actor=actor,
            role=role_label,
            audit_action='remediation.rolled_back',
            verification=outcome,
            finding_status='re-opened',
        )

    def query_nlq(
        self,
        question: str,
        *,
        workspace: str | None = None,
        actor: str = 'admin',
        roles: list[str] | str = 'admin',
    ) -> dict[str, Any]:
        role_label = self._require_role(roles, 'nlq:query', actor=actor)
        findings = self.store.list_findings(workspace=workspace)
        metrics = self.store.get_dashboard_metrics(workspace=workspace)
        remediations = self.store.list_remediations(workspace=workspace)
        audit = self.store.list_audit_logs(limit=20)
        res = answer_natural_language_query(
            question,
            findings=findings,
            metrics=metrics,
            remediations=remediations,
            audit_summary=audit,
        )
        self.store.append_audit(
            actor=actor,
            role=role_label,
            action='nlq.queried',
            target_type='workspace',
            target_id=workspace or 'all',
            details={'question': res['question'], 'flags': res['prompt_guard_flags'], 'matched': res['matched_count']},
        )
        return res

    def seed_demo_sandbox(self, demo_dir: str | Path, *, workspace: str = 'aegis-demo') -> dict[str, Any]:
        """Create a realistic local sandbox project (with vulnerable deps, SAST, Dockerfile, and SBOM) and scan it."""
        root = Path(demo_dir)
        root.mkdir(parents=True, exist_ok=True)
        (root / 'requirements.txt').write_text(
            'requests==2.31.0\nurllib3==2.0.2\nwerkzeug==3.0.1\nPyYAML==5.3.1\njinja2==3.1.2\n',
            encoding='utf-8',
        )
        (root / 'app.py').write_text(
            'import requests\nimport yaml\n\n'
            'def load_cfg(raw):\n'
            '    return yaml.load(raw)\n\n'
            'def fetch_partner(url):\n'
            '    return requests.get(url, verify=False, timeout=5)\n',
            encoding='utf-8',
        )
        (root / 'Dockerfile').write_text(
            'FROM python:3.11-slim\nWORKDIR /app\nCOPY . .\nCMD ["python", "app.py"]\n',
            encoding='utf-8',
        )
        # CycloneDX SBOM containing an unreachable library (pillow) AND overlapping urllib3 to showcase deduplication & reachability!
        (root / 'bom.cdx.json').write_text(
            '{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": ['
            '{"name": "urllib3", "version": "2.0.2"},'
            '{"name": "pillow", "version": "10.0.0"},'
            '{"name": "log4j-core", "version": "2.14.1"}'
            ']}',
            encoding='utf-8',
        )
        return self.run_unified_scan(
            workspace=workspace,
            project_path=str(root),
            asset_context={'internet_facing': True, 'business_criticality': 'critical'},
            actor='aegis-demo',
            roles='admin',
            sync_faraday=True,
        )
