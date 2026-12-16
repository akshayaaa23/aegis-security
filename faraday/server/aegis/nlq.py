"""Explainable Natural-Language Security Posture Querying (NLQ) with prompt-injection guardrails."""
from __future__ import annotations

import re
from typing import Any

from faraday.server.aegis.safety import sanitize_untrusted_text


def answer_natural_language_query(
    question: str,
    *,
    findings: list[dict[str, Any]],
    metrics: dict[str, Any],
    remediations: list[dict[str, Any]],
    audit_summary: dict[str, Any],
) -> dict[str, Any]:
    """Translate a natural-language security question into deterministic, grounded answers + Faraday filters."""
    safe_question, flags = sanitize_untrusted_text(question, max_length=500)
    q = safe_question.lower()

    # Build structured filter conditions + Faraday FlaskRestlessSchema equivalent
    filters: list[dict[str, Any]] = []
    matched = list(findings)

    if any(w in q for w in ('kev', 'known exploited', 'cisa', 'actively exploited')):
        matched = [f for f in matched if f.get('kev')]
        filters.append({'name': 'kev', 'op': 'eq', 'val': True})

    if any(w in q for w in ('internet', 'exposed', 'external', 'public')):
        matched = [f for f in matched if f.get('internet_facing')]
        filters.append({'name': 'internet_facing', 'op': 'eq', 'val': True})

    if 'unreachable' in q:
        matched = [f for f in matched if not f.get('code_reachable', True)]
        filters.append({'name': 'code_reachable', 'op': 'eq', 'val': False})
    elif 'reachable' in q:
        matched = [f for f in matched if f.get('code_reachable', True)]
        filters.append({'name': 'code_reachable', 'op': 'eq', 'val': True})

    for prio_key in ('p0', 'p1', 'p2', 'p3'):
        if prio_key in q:
            matched = [f for f in matched if f.get('aegis_priority', '').lower().startswith(prio_key)]
            filters.append({'name': 'aegis_priority', 'op': 'ilike', 'val': f'{prio_key.upper()}%'})

    for sev in ('critical', 'high', 'medium', 'low'):
        if sev in q:
            matched = [f for f in matched if f.get('severity') == sev]
            filters.append({'name': 'severity', 'op': 'eq', 'val': sev})

    if 'verified' in q:
        matched = [f for f in matched if f.get('status') == 'verified']
        filters.append({'name': 'status', 'op': 'eq', 'val': 'verified'})
    elif 'open' in q or 'unfixed' in q or 'unresolved' in q:
        matched = [f for f in matched if f.get('status') in ('open', 're-opened')]
        filters.append({'name': 'status', 'op': 'in', 'val': ['open', 're-opened']})

    cve_match = re.findall(r'cve-\d{4}-\d{4,7}', q, re.IGNORECASE)
    if cve_match:
        target_cve = cve_match[0].upper()
        matched = [f for f in matched if target_cve in (f.get('cves') or [])]
        filters.append({'name': 'cve', 'op': 'any', 'val': target_cve})

    faraday_q = {'filters': [{'name': f['name'], 'op': f['op'], 'val': f['val']} for f in filters]}

    # Intent-specific grounded response
    kpis = metrics['kpis']
    if any(w in q for w in ('mttr', 'benchmark', 'fatigue', 'posture', 'summary', 'metric', 'risk')):
        answer = (
            f"Workspace security posture: {kpis['open_findings']} open unique findings "
            f"({kpis['kev_open_count']} CISA KEV), average open AEGIS risk {kpis['avg_open_aegis_risk']}/100, "
            f"MTTR {kpis['mttr_minutes']} min, {kpis['verified_fixes']} verified fixes, "
            f"deduplication eliminated {kpis['duplicates_eliminated']} duplicates ({kpis['dedup_reduction_pct']}%), "
            f"and AEGIS reduced urgent alert fatigue by {kpis['alert_fatigue_reduction_pct']}% vs. CVSS-only ranking."
        )
    elif any(w in q for w in ('approval', 'remediat', 'patch', 'fix', 'pending', 'pr')):
        pending = [r for r in remediations if r['status'] == 'pending_approval']
        verified = [r for r in remediations if r['status'] == 'verified']
        answer = (
            f"Remediation pipeline: {len(remediations)} total proposals — "
            f"{len(pending)} awaiting human approval, {len(verified)} closed-loop verified. "
            f"Matched {len(matched)} findings for your query."
        )
    elif any(w in q for w in ('audit', 'who approved', 'chain', 'tamper', 'compliance')):
        answer = (
            f"Audit log integrity: {'VALID (SHA-256 chain intact)' if audit_summary['chain_valid'] else 'BROKEN'} "
            f"across {audit_summary['total_entries']} recorded governance events."
        )
    elif any(w in q for w in ('why', 'explain', 'score', 'rank')) and matched:
        top = matched[0]
        answer = (
            f"Top matched finding \"{top['title']}\" has AEGIS score {top['aegis_score']}/100 ({top['aegis_priority']}) "
            f"vs CVSS-only {top['cvss_only_score']}/100. Breakdown: {top['rationale']}."
        )
    else:
        top_titles = '; '.join(f"{f['title']} ({f['aegis_priority']}, {f['aegis_score']})" for f in matched[:3])
        answer = (
            f"Found {len(matched)} matching unique finding(s)"
            + (f": {top_titles}." if top_titles else ".")
        )

    return {
        'question': safe_question,
        'prompt_guard_flags': flags,
        'answer': answer,
        'matched_count': len(matched),
        'matched_findings': matched[:25],
        'faraday_filter_json': faraday_q,
    }
