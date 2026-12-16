"""Safety controls: prompt-injection sanitization, target validation, and least-privilege RBAC."""
from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

# Patterns commonly used in prompt injection / instruction hijacking inside untrusted text
# (banners, HTTP headers, source comments, package metadata, or user NLQ inputs).
PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ('instruction_override', re.compile(r'(?i)\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)\b')),
    ('role_hijack', re.compile(r'(?i)(^|\n)\s*(system|assistant|developer)\s*:\s*')),
    ('special_token', re.compile(r'(<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[INST\]|\[/INST\])')),
    ('tool_exfiltration', re.compile(r'(?i)\b(execute|run|invoke)\s+(shell|bash|powershell|cmd|curl|wget)\b.*\b(secret|token|password|env|key)\b')),
    ('hidden_markdown_exfil', re.compile(r'!\[[^\]]*\]\(https?://[^)]*(secret|token|key|passwd)=', re.IGNORECASE)),
)

# Role-based least-privilege policy aligned with Faraday's 5 built-in roles.
ROLE_CAPABILITIES: dict[str, frozenset[str]] = {
    'admin': frozenset({
        'scan:run',
        'finding:triage',
        'asset:configure',
        'remediation:propose',
        'remediation:approve',
        'remediation:apply',
        'remediation:rollback',
        'remediation:verify',
        'audit:read',
        'nlq:query',
    }),
    'workspace_admin': frozenset({
        'scan:run',
        'finding:triage',
        'asset:configure',
        'remediation:propose',
        'remediation:approve',
        'remediation:apply',
        'remediation:rollback',
        'remediation:verify',
        'audit:read',
        'nlq:query',
    }),
    'asset_owner': frozenset({
        'finding:triage',
        'asset:configure',
        'remediation:approve',
        'remediation:verify',
        'audit:read',
        'nlq:query',
    }),
    'pentester': frozenset({
        'scan:run',
        'finding:triage',
        'remediation:propose',
        'remediation:verify',
        'audit:read',
        'nlq:query',
    }),
    'client': frozenset({
        'audit:read',
        'nlq:query',
    }),
}


def aegis_scanning_enabled() -> bool:
    return os.getenv('AEGIS_SCANNING_ENABLED', 'true').strip().lower() in ('1', 'true', 'yes', 'on')


def sanitize_untrusted_text(text: str | None, max_length: int = 2000) -> tuple[str, list[str]]:
    """Strip control characters and neutralize prompt-injection patterns in untrusted text.

    Returns `(sanitized_text, detected_flags)`.
    """
    if not text:
        return '', []

    cleaned = ''.join(ch for ch in str(text) if ch in ('\n', '\t') or ord(ch) >= 32)
    flags: list[str] = []

    for label, pattern in PROMPT_INJECTION_PATTERNS:
        if pattern.search(cleaned):
            flags.append(label)
            cleaned = pattern.sub(f'[REDACTED_UNTRUSTED:{label}]', cleaned)

    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length] + '...[truncated]'

    return cleaned, flags


def check_least_privilege(
    roles: Iterable[str] | str | None,
    action: str,
    *,
    actor: str | None = None,
    proposer: str | None = None,
    enforce_separation_of_duties: bool = False,
) -> tuple[bool, str]:
    """Verify whether `roles` grant `action`, optionally enforcing separation of duties."""
    if isinstance(roles, str):
        role_list = [roles.strip().lower()] if roles.strip() else []
    elif roles:
        role_list = [str(r).strip().lower() for r in roles if str(r).strip()]
    else:
        role_list = []

    if not role_list:
        return False, f'Access denied: no role assigned for action "{action}".'

    allowed_actions: set[str] = set()
    for role in role_list:
        allowed_actions.update(ROLE_CAPABILITIES.get(role, ()))

    if action not in allowed_actions:
        return (
            False,
            f'Access denied: role(s) {role_list} do not grant "{action}" under least-privilege policy.',
        )

    if (
        enforce_separation_of_duties
        and action == 'remediation:approve'
        and actor
        and proposer
        and actor == proposer
    ):
        return (
            False,
            f'Separation of duties violation: proposer "{proposer}" cannot self-approve remediation.',
        )

    return True, 'Allowed'


def validate_scan_target(
    *,
    project_path: str | None = None,
    web_url: str | None = None,
    network_host: str | None = None,
    allowed_root: str | Path | None = None,
    block_private_targets: bool = False,
) -> dict[str, str]:
    """Validate and normalize scan targets against path traversal, SSRF, and malformed URLs/hosts."""
    validated: dict[str, str] = {}

    def _check_public_ip(host_str: str) -> None:
        if not block_private_targets:
            return
        lower = host_str.strip().lower()
        if lower in ('localhost', '127.0.0.1', '::1', '0.0.0.0') or lower.endswith('.local'):
            raise ValueError(f'Target "{host_str}" is blocked in public mode (private/loopback host).')
        try:
            ip = ipaddress.ip_address(lower)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                raise ValueError(f'Target IP "{host_str}" is blocked in public mode.')
        except ValueError as exc:
            if 'blocked in public mode' in str(exc):
                raise

    if project_path:
        candidate = Path(project_path).resolve()
        if allowed_root is not None:
            root = Path(allowed_root).resolve()
            if candidate != root and root not in candidate.parents:
                raise ValueError(f'project_path "{project_path}" escapes allowed workspace root "{root}".')
        if not candidate.exists():
            raise ValueError(f'project_path "{project_path}" does not exist.')
        validated['project_path'] = str(candidate)

    if web_url:
        parsed = urlparse(web_url.strip())
        if parsed.scheme not in ('http', 'https') or not parsed.netloc:
            raise ValueError(f'Invalid web_url "{web_url}": must be http:// or https:// with host.')
        if parsed.hostname:
            _check_public_ip(parsed.hostname)
        validated['web_url'] = web_url.strip()

    if network_host:
        host_clean = network_host.strip()
        if not host_clean or any(ch in host_clean for ch in (';', '&', '|', '`', '$', ' ')):
            raise ValueError(f'Invalid network_host "{network_host}".')
        try:
            ipaddress.ip_address(host_clean)
        except ValueError:
            if not re.match(r'^[a-zA-Z0-9.-]{1,253}$', host_clean):
                raise ValueError(f'Invalid hostname "{network_host}".')
        _check_public_ip(host_clean)
        validated['network_host'] = host_clean

    return validated
