"""Unified multi-surface vulnerability scanner, SBOM analyzer, and deduplication engine."""
from __future__ import annotations

import ast
import hashlib
import http.client
import json
import re
import socket
import ssl
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

try:
    from packaging.version import InvalidVersion, Version
except ImportError:  # pragma: no cover - fallback when packaging isn't installed
    InvalidVersion = ValueError
    Version = None

from faraday.server.aegis.safety import sanitize_untrusted_text

# Curated offline vulnerability advisory table with exact fixed versions for autonomous remediation.
PACKAGE_ADVISORIES: dict[str, list[dict[str, Any]]] = {
    'requests': [{
        'cve': 'CVE-2024-35195',
        'cwe': 'CWE-295',
        'affected_lt': '2.32.0',
        'fixed_version': '2.32.3',
        'severity': 'medium',
        'cvss': 5.6,
        'title': 'requests Session cert verification bypass across redirects',
        'remediation_hint': 'Upgrade requests to >=2.32.3.',
    }],
    'urllib3': [{
        'cve': 'CVE-2023-43804',
        'cwe': 'CWE-200',
        'affected_lt': '2.0.6',
        'fixed_version': '2.2.3',
        'severity': 'high',
        'cvss': 8.1,
        'title': 'urllib3 Cookie header leak on cross-origin redirect',
        'remediation_hint': 'Upgrade urllib3 to >=2.2.3.',
    }],
    'werkzeug': [{
        'cve': 'CVE-2024-34069',
        'cwe': 'CWE-94',
        'affected_lt': '3.0.3',
        'fixed_version': '3.0.6',
        'severity': 'high',
        'cvss': 7.5,
        'title': 'Werkzeug debugger RCE via host/origin validation bypass',
        'remediation_hint': 'Upgrade Werkzeug to >=3.0.6 and never enable debugger in production.',
    }],
    'jinja2': [{
        'cve': 'CVE-2024-34064',
        'cwe': 'CWE-79',
        'affected_lt': '3.1.4',
        'fixed_version': '3.1.5',
        'severity': 'medium',
        'cvss': 5.4,
        'title': 'Jinja2 xmlattr filter Cross-Site Scripting',
        'remediation_hint': 'Upgrade Jinja2 to >=3.1.5.',
    }],
    'pillow': [{
        'cve': 'CVE-2023-50447',
        'cwe': 'CWE-94',
        'affected_lt': '10.2.0',
        'fixed_version': '10.4.0',
        'severity': 'high',
        'cvss': 8.1,
        'title': 'Pillow ImageMath.eval arbitrary code execution',
        'remediation_hint': 'Upgrade Pillow to >=10.4.0.',
    }],
    'pyyaml': [{
        'cve': 'CVE-2020-14343',
        'cwe': 'CWE-502',
        'affected_lt': '5.4',
        'fixed_version': '6.0.2',
        'severity': 'critical',
        'cvss': 9.8,
        'title': 'PyYAML FullLoader arbitrary code execution',
        'remediation_hint': 'Upgrade PyYAML to >=6.0.2 and replace yaml.load with yaml.safe_load.',
    }],
    'cryptography': [{
        'cve': 'CVE-2024-26130',
        'cwe': 'CWE-476',
        'affected_lt': '42.0.4',
        'fixed_version': '43.0.1',
        'severity': 'high',
        'cvss': 7.5,
        'title': 'cryptography NULL pointer dereference in PKCS12 serialization',
        'remediation_hint': 'Upgrade cryptography to >=43.0.1.',
    }],
    'lodash': [{
        'cve': 'CVE-2021-23337',
        'cwe': 'CWE-94',
        'affected_lt': '4.17.21',
        'fixed_version': '4.17.21',
        'severity': 'high',
        'cvss': 7.2,
        'title': 'lodash command injection via template function',
        'remediation_hint': 'Upgrade lodash to >=4.17.21.',
    }],
    'express': [{
        'cve': 'CVE-2024-29041',
        'cwe': 'CWE-601',
        'affected_lt': '4.19.2',
        'fixed_version': '4.21.1',
        'severity': 'medium',
        'cvss': 6.1,
        'title': 'Express open redirect via malformed URL in res.location',
        'remediation_hint': 'Upgrade express to >=4.21.1.',
    }],
    'log4j-core': [{
        'cve': 'CVE-2021-44228',
        'cwe': 'CWE-917',
        'affected_lt': '2.17.1',
        'fixed_version': '2.23.1',
        'severity': 'critical',
        'cvss': 10.0,
        'title': 'Apache Log4j2 JNDI Remote Code Execution (Log4Shell)',
        'remediation_hint': 'Upgrade log4j-core to >=2.23.1.',
    }],
}

# Import alias mapping when Python package name differs from PyPI distribution name
PACKAGE_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    'pyyaml': ('yaml',),
    'pillow': ('pil', 'pillow'),
    'beautifulsoup4': ('bs4',),
    'python-dateutil': ('dateutil',),
    'scikit-learn': ('sklearn',),
}

COMMON_PORTS: dict[int, str] = {
    21: 'ftp',
    22: 'ssh',
    25: 'smtp',
    80: 'http',
    443: 'https',
    3306: 'mysql',
    5432: 'postgresql',
    5985: 'faraday-http',
    6379: 'redis',
    8000: 'http-alt',
    8080: 'http-proxy',
    8443: 'https-alt',
}

REQ_LINE_RE = re.compile(r'^\s*([a-zA-Z0-9_.-]+)\s*(?:([=<>!~]=?)\s*([a-zA-Z0-9.*+-]+))?')
SECRET_LINE_RE = re.compile(
    r'(?i)(api_key|secret_key|password|passwd|aws_secret_access_key|private_key)\s*=\s*["\']([^"\']{8,})["\']'
)
SKIP_DIRS = {'.git', 'node_modules', 'venv', '.venv', '__pycache__', 'www', 'migrations'}


def _make_finding(
    *,
    scanner: str,
    asset: str,
    title: str,
    description: str,
    severity: str,
    category: str,
    cves: list[str] | None = None,
    cwe: str | None = None,
    cvss: float | None = None,
    location: str = '',
    port: int | None = None,
    protocol: str | None = None,
    package_name: str | None = None,
    installed_version: str | None = None,
    fixed_version: str | None = None,
    code_reachable: bool | None = None,
    remediation_hint: str = '',
    evidence: str = '',
    remediation_type: str | None = None,
) -> dict[str, Any]:
    safe_title, title_flags = sanitize_untrusted_text(title, max_length=240)
    safe_desc, desc_flags = sanitize_untrusted_text(description, max_length=1500)
    safe_evidence, ev_flags = sanitize_untrusted_text(evidence, max_length=1000)
    injection_flags = sorted(set(title_flags + desc_flags + ev_flags))

    return {
        'scanner': scanner,
        'asset': asset,
        'title': safe_title,
        'description': safe_desc,
        'severity': severity.lower(),
        'category': category,
        'cves': sorted({c.upper() for c in (cves or []) if c}),
        'cwe': cwe or '',
        'cvss': cvss,
        'location': location,
        'port': port,
        'protocol': protocol,
        'package_name': package_name,
        'installed_version': installed_version,
        'fixed_version': fixed_version,
        'code_reachable': code_reachable,
        'remediation_hint': remediation_hint,
        'evidence': safe_evidence,
        'remediation_type': remediation_type,
        'prompt_injection_flags': injection_flags,
    }


def _parse_version_tuple(raw: str) -> tuple[int, ...]:
    nums = [int(p) for p in re.findall(r'\d+', raw.split('+', 1)[0])]
    if not nums:
        raise ValueError(f'Unparseable version: {raw}')
    return tuple(nums)


def _version_is_vulnerable(installed: str, affected_lt: str) -> bool:
    clean = installed.strip().lstrip('^~v=<> ')
    if not clean:
        return False
    try:
        if Version is not None:
            return Version(clean) < Version(affected_lt)
        return _parse_version_tuple(clean) < _parse_version_tuple(affected_lt)
    except (InvalidVersion, ValueError):
        return False


def _collect_python_imports(root: Path) -> set[str]:
    """AST-scan Python source files to determine reachable imported modules."""
    imported: set[str] = set()
    for py_file in root.rglob('*.py'):
        if any(part in SKIP_DIRS for part in py_file.parts):
            continue
        try:
            source = py_file.read_text(encoding='utf-8', errors='ignore')
            tree = ast.parse(source)
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split('.')[0].lower())
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split('.')[0].lower())
    return imported


def _is_package_reachable(pkg_name: str, imported_modules: set[str]) -> bool:
    norm = pkg_name.lower().replace('-', '_')
    aliases = PACKAGE_IMPORT_ALIASES.get(pkg_name.lower(), ())
    candidates = {norm, pkg_name.lower(), *aliases}
    return any(c in imported_modules for c in candidates)


def _check_dependency(
    *,
    scanner: str,
    asset: str,
    pkg_name: str,
    version_str: str,
    location: str,
    imported_modules: set[str] | None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    advisories = PACKAGE_ADVISORIES.get(pkg_name.lower(), [])
    for adv in advisories:
        if _version_is_vulnerable(version_str, adv['affected_lt']):
            reachable = (
                _is_package_reachable(pkg_name, imported_modules)
                if imported_modules is not None
                else True
            )
            findings.append(_make_finding(
                scanner=scanner,
                asset=asset,
                title=f'{pkg_name} {version_str} — {adv["title"]}',
                description=(
                    f'Detected vulnerable package {pkg_name}=={version_str} in {location} '
                    f'(fixed in {adv["fixed_version"]}). '
                    f'Code reachability: {"reachable" if reachable else "not directly imported"}.'
                ),
                severity=adv['severity'],
                category='dependency',
                cves=[adv['cve']],
                cwe=adv['cwe'],
                cvss=adv['cvss'],
                location=location,
                package_name=pkg_name.lower(),
                installed_version=version_str,
                fixed_version=adv['fixed_version'],
                code_reachable=reachable,
                remediation_hint=adv['remediation_hint'],
                evidence=f'{pkg_name}=={version_str}',
                remediation_type='dependency_upgrade',
            ))
    return findings


def scan_project_path(project_path: str | Path, max_files: int = 250) -> list[dict[str, Any]]:
    """Scan local source, dependency manifests, CycloneDX SBOMs, and Docker/IaC configs."""
    root = Path(project_path).resolve()
    asset = root.name or str(root)
    findings: list[dict[str, Any]] = []
    imported_modules = _collect_python_imports(root) if root.is_dir() else set()

    files_to_scan: list[Path]
    if root.is_file():
        files_to_scan = [root]
    else:
        files_to_scan = [
            p for p in root.rglob('*')
            if p.is_file() and not any(part in SKIP_DIRS for part in p.parts)
        ][:max_files]

    for file_path in files_to_scan:
        rel_path = str(file_path.relative_to(root)) if root.is_dir() else file_path.name
        fname = file_path.name.lower()

        if fname == 'requirements.txt' or fname.startswith('requirements') and fname.endswith('.txt'):
            try:
                lines = file_path.read_text(encoding='utf-8', errors='ignore').splitlines()
            except OSError:
                continue
            for idx, line in enumerate(lines, start=1):
                stripped = line.split('#', 1)[0].strip()
                if not stripped or stripped.startswith('-'):
                    continue
                match = REQ_LINE_RE.match(stripped)
                if match and match.group(2) in ('==', '<=', '~=') and match.group(3):
                    pkg, ver = match.group(1), match.group(3)
                    findings.extend(_check_dependency(
                        scanner='aegis_sbom_scanner',
                        asset=asset,
                        pkg_name=pkg,
                        version_str=ver,
                        location=f'{rel_path}:{idx}',
                        imported_modules=imported_modules,
                    ))

        elif fname == 'package.json':
            try:
                pkg_json = json.loads(file_path.read_text(encoding='utf-8', errors='ignore'))
            except (OSError, ValueError):
                continue
            for section in ('dependencies', 'devDependencies'):
                deps = pkg_json.get(section) or {}
                if isinstance(deps, dict):
                    for pkg, ver in deps.items():
                        findings.extend(_check_dependency(
                            scanner='aegis_sbom_scanner',
                            asset=asset,
                            pkg_name=pkg,
                            version_str=str(ver),
                            location=f'{rel_path}#{section}',
                            imported_modules=None,
                        ))

        elif fname.endswith('.cdx.json') or ('sbom' in fname and fname.endswith('.json')):
            try:
                sbom_data = json.loads(file_path.read_text(encoding='utf-8', errors='ignore'))
            except (OSError, ValueError):
                continue
            findings.extend(ingest_cyclonedx_sbom(sbom_data, asset=asset, location=rel_path))

        elif fname == 'dockerfile':
            try:
                content = file_path.read_text(encoding='utf-8', errors='ignore')
            except OSError:
                continue
            if not re.search(r'(?im)^\s*USER\s+(?!root\b)\S+', content):
                findings.append(_make_finding(
                    scanner='aegis_iac_scanner',
                    asset=asset,
                    title='Container runs as root (missing non-root USER in Dockerfile)',
                    description='Dockerfile does not switch to a non-root USER, increasing container breakout blast radius.',
                    severity='medium',
                    category='misconfiguration',
                    cwe='CWE-250',
                    cvss=5.9,
                    location=rel_path,
                    code_reachable=True,
                    remediation_hint='Add a dedicated non-root user and USER directive in Dockerfile.',
                    evidence='Missing non-root USER instruction',
                    remediation_type='dockerfile_user',
                ))
            if re.search(r'(?im)^\s*FROM\s+\S+:latest\b', content):
                findings.append(_make_finding(
                    scanner='aegis_iac_scanner',
                    asset=asset,
                    title='Unpinned ":latest" base image tag in Dockerfile',
                    description='Using mutable :latest tags prevents reproducible builds and introduces supply-chain drift.',
                    severity='low',
                    category='misconfiguration',
                    cwe='CWE-1104',
                    cvss=3.7,
                    location=rel_path,
                    code_reachable=True,
                    remediation_hint='Pin base image to an immutable version tag or SHA256 digest.',
                    evidence='FROM ...:latest',
                ))

        elif file_path.suffix == '.py':
            try:
                source = file_path.read_text(encoding='utf-8', errors='ignore')
            except OSError:
                continue
            findings.extend(_scan_python_sast(source, asset=asset, rel_path=rel_path))

    return findings


def _scan_python_sast(source: str, *, asset: str, rel_path: str) -> list[dict[str, Any]]:
    """Lightweight AST + pattern SAST for high-signal Python flaws."""
    findings: list[dict[str, Any]] = []
    lines = source.splitlines()

    for idx, line in enumerate(lines, start=1):
        if 'verify=False' in line:
            findings.append(_make_finding(
                scanner='aegis_sast_scanner',
                asset=asset,
                title='TLS certificate verification disabled (verify=False)',
                description='Disabling TLS verification allows Man-in-the-Middle attacks against outbound HTTPS calls.',
                severity='high',
                category='misconfiguration',
                cwe='CWE-295',
                cvss=7.4,
                location=f'{rel_path}:{idx}',
                code_reachable=True,
                remediation_hint='Set verify=True or provide an explicit CA bundle path.',
                evidence=line.strip(),
                remediation_type='python_verify_tls',
            ))
        if re.search(r'\byaml\.load\s*\(', line) and 'Loader=' not in line:
            findings.append(_make_finding(
                scanner='aegis_sast_scanner',
                asset=asset,
                title='Unsafe YAML deserialization (yaml.load without SafeLoader)',
                description='Calling yaml.load() without SafeLoader enables arbitrary Python object instantiation / RCE.',
                severity='critical',
                category='code',
                cves=['CVE-2020-14343'],
                cwe='CWE-502',
                cvss=9.8,
                location=f'{rel_path}:{idx}',
                code_reachable=True,
                remediation_hint='Replace yaml.load(...) with yaml.safe_load(...).',
                evidence=line.strip(),
                remediation_type='python_yaml_safe_load',
            ))
        if re.search(r'\bWTF_CSRF_ENABLED\s*[\'"]?\s*[:=]\s*False', line):
            findings.append(_make_finding(
                scanner='aegis_sast_scanner',
                asset=asset,
                title='Global CSRF protection disabled (WTF_CSRF_ENABLED=False)',
                description='Disabling CSRF protection globally exposes cookie-authenticated state-changing endpoints.',
                severity='medium',
                category='misconfiguration',
                cwe='CWE-352',
                cvss=6.5,
                location=f'{rel_path}:{idx}',
                code_reachable=True,
                remediation_hint='Enable CSRF protection for session-authenticated browser routes.',
                evidence=line.strip(),
            ))
        if SECRET_LINE_RE.search(line) and 'test' not in rel_path.lower() and 'example' not in line.lower():
            findings.append(_make_finding(
                scanner='aegis_sast_scanner',
                asset=asset,
                title='Potential hardcoded credential or secret in source code',
                description='Detected hardcoded secret-like assignment; secrets should come from a vault or environment.',
                severity='high',
                category='secret',
                cwe='CWE-798',
                cvss=7.5,
                location=f'{rel_path}:{idx}',
                code_reachable=True,
                remediation_hint='Move secret to environment variables or a secrets manager and rotate exposed keys.',
                evidence='[credential assignment redacted]',
            ))

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ''
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr

            if func_name in ('Popen', 'run', 'call', 'check_output'):
                for kw in node.keywords:
                    if kw.arg == 'shell' and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append(_make_finding(
                            scanner='aegis_sast_scanner',
                            asset=asset,
                            title=f'Subprocess invocation with shell=True ({func_name})',
                            description='Passing shell=True increases risk of OS command injection if arguments include untrusted input.',
                            severity='high',
                            category='code',
                            cwe='CWE-78',
                            cvss=7.8,
                            location=f'{rel_path}:{getattr(node, "lineno", 1)}',
                            code_reachable=True,
                            remediation_hint='Pass an argument list with shell=False.',
                            evidence=f'{func_name}(..., shell=True)',
                        ))
            elif func_name in ('eval', 'exec'):
                findings.append(_make_finding(
                    scanner='aegis_sast_scanner',
                    asset=asset,
                    title=f'Dynamic code execution via {func_name}()',
                    description=f'Use of {func_name}() can execute arbitrary code if fed untrusted input.',
                    severity='high',
                    category='code',
                    cwe='CWE-95',
                    cvss=7.5,
                    location=f'{rel_path}:{getattr(node, "lineno", 1)}',
                    code_reachable=True,
                    remediation_hint=f'Replace {func_name}() with safe parsing (e.g., ast.literal_eval or JSON).',
                    evidence=f'{func_name}(...)',
                ))

    return findings


def scan_web_target(web_url: str, timeout: float = 4.0) -> list[dict[str, Any]]:
    """Probe an HTTP/HTTPS endpoint for security header gaps, CORS flaws, TLS issues, and leaks."""
    parsed = urlparse(web_url)
    host = parsed.hostname or web_url
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    asset = f'{host}:{port}'
    findings: list[dict[str, Any]] = []

    def _open_conn() -> http.client.HTTPConnection:
        if parsed.scheme == 'https':
            ctx = ssl.create_default_context()
            return http.client.HTTPSConnection(host, port=port, timeout=timeout, context=ctx)
        return http.client.HTTPConnection(host, port=port, timeout=timeout)

    try:
        conn = _open_conn()
        path = parsed.path or '/'
        if parsed.query:
            path = f'{path}?{parsed.query}'
        conn.request('GET', path, headers={'User-Agent': 'AEGIS-Scanner/1.0'})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        resp.read(4096)
        conn.close()
    except ssl.SSLError as exc:
        findings.append(_make_finding(
            scanner='aegis_web_scanner',
            asset=asset,
            title='TLS handshake or certificate validation failure',
            description=f'HTTPS endpoint failed strict TLS validation: {exc}',
            severity='high',
            category='tls',
            cwe='CWE-295',
            cvss=7.4,
            location=web_url,
            port=port,
            protocol='tcp',
            code_reachable=True,
            remediation_hint='Install a valid CA-signed certificate and enforce TLS 1.2+.',
            evidence=str(exc),
        ))
        return findings
    except OSError as exc:
        findings.append(_make_finding(
            scanner='aegis_web_scanner',
            asset=asset,
            title='Web target unreachable during scan',
            description=f'Could not connect to {web_url}: {exc}',
            severity='informational',
            category='availability',
            cvss=0.0,
            location=web_url,
            port=port,
            protocol='tcp',
            code_reachable=True,
            evidence=str(exc),
        ))
        return findings

    required_headers = (
        ('content-security-policy', 'Missing Content-Security-Policy (CSP) header', 'medium', 'CWE-693', 5.4),
        ('x-content-type-options', 'Missing X-Content-Type-Options: nosniff header', 'low', 'CWE-16', 3.7),
        ('x-frame-options', 'Missing X-Frame-Options clickjacking protection', 'medium', 'CWE-1021', 4.7),
    )
    if parsed.scheme == 'https':
        required_headers += (
            ('strict-transport-security', 'Missing Strict-Transport-Security (HSTS) header', 'medium', 'CWE-319', 5.3),
        )

    for header_name, title, sev, cwe, cvss in required_headers:
        if header_name not in headers:
            findings.append(_make_finding(
                scanner='aegis_web_scanner',
                asset=asset,
                title=title,
                description=f'HTTP response from {web_url} omits {header_name}.',
                severity=sev,
                category='web_headers',
                cwe=cwe,
                cvss=cvss,
                location=web_url,
                port=port,
                protocol='tcp',
                code_reachable=True,
                remediation_hint=f'Configure {header_name} in reverse proxy or Flask after_request middleware.',
                evidence=f'HTTP {resp.status} missing {header_name}',
                remediation_type='http_security_headers',
            ))

    acao = headers.get('access-control-allow-origin', '')
    acac = headers.get('access-control-allow-credentials', '').lower()
    if acao == '*' and acac == 'true':
        findings.append(_make_finding(
            scanner='aegis_web_scanner',
            asset=asset,
            title='Wildcard CORS with Allow-Credentials enabled',
            description='Access-Control-Allow-Origin: * combined with Allow-Credentials: true weakens origin isolation.',
            severity='high',
            category='web_cors',
            cwe='CWE-942',
            cvss=7.5,
            location=web_url,
            port=port,
            protocol='tcp',
            code_reachable=True,
            remediation_hint='Restrict Access-Control-Allow-Origin to an explicit allowlist.',
            evidence=f'ACAO={acao}, ACAC={acac}',
        ))

    server_hdr = headers.get('server', '')
    if server_hdr:
        findings.append(_make_finding(
            scanner='aegis_web_scanner',
            asset=asset,
            title=f'HTTP Server banner disclosure ({server_hdr})',
            description='Server response header leaks exact software stack/version to reconnaissance.',
            severity='informational',
            category='recon',
            cwe='CWE-200',
            cvss=0.0,
            location=web_url,
            port=port,
            protocol='tcp',
            code_reachable=True,
            remediation_hint='Suppress or normalize the Server response header.',
            evidence=f'Server: {server_hdr}',
        ))

    # Probe common exposed sensitive paths
    for sensitive_path in ('/.env', '/.git/HEAD'):
        try:
            probe_conn = _open_conn()
            probe_conn.request('GET', urljoin(parsed.path or '/', sensitive_path.lstrip('/')),
                               headers={'User-Agent': 'AEGIS-Scanner/1.0'})
            probe_resp = probe_conn.getresponse()
            body = probe_resp.read(256).decode('utf-8', errors='ignore')
            probe_conn.close()
            if probe_resp.status == 200 and ('ref: refs/' in body or '=' in body):
                findings.append(_make_finding(
                    scanner='aegis_web_scanner',
                    asset=asset,
                    title=f'Sensitive file exposed: {sensitive_path}',
                    description=f'Unauthenticated GET {sensitive_path} returned HTTP 200 with sensitive content.',
                    severity='critical',
                    category='exposure',
                    cwe='CWE-538',
                    cvss=9.1,
                    location=f'{web_url.rstrip("/")}{sensitive_path}',
                    port=port,
                    protocol='tcp',
                    code_reachable=True,
                    remediation_hint=f'Block web access to {sensitive_path} and rotate any exposed secrets.',
                    evidence=f'HTTP 200 on {sensitive_path}',
                ))
        except OSError:
            continue

    return findings


def scan_network_target(host: str, ports: list[int] | None = None, timeout: float = 0.6) -> list[dict[str, Any]]:
    """Pure-Python TCP port probe, banner grab, and TLS protocol check."""
    ports_to_scan = ports or list(COMMON_PORTS.keys())
    findings: list[dict[str, Any]] = []

    for port in ports_to_scan:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            result = sock.connect_ex((host, int(port)))
            if result != 0:
                continue
            service_name = COMMON_PORTS.get(int(port), 'tcp-service')
            banner = ''
            try:
                sock.sendall(b'\r\n')
                banner = sock.recv(256).decode('utf-8', errors='ignore').strip()
            except OSError:
                banner = ''

            is_risky_cleartext = int(port) in (21, 23, 6379)
            severity = 'high' if int(port) == 6379 else ('medium' if is_risky_cleartext else 'informational')
            cvss = 7.5 if int(port) == 6379 else (5.3 if is_risky_cleartext else 0.0)
            title = (
                f'Exposed Redis/cleartext service on {host}:{port}'
                if is_risky_cleartext
                else f'Open network port {port}/{service_name} on {host}'
            )
            findings.append(_make_finding(
                scanner='aegis_network_scanner',
                asset=host,
                title=title,
                description=f'TCP port {port} ({service_name}) accepted connections on {host}.',
                severity=severity,
                category='network',
                cwe='CWE-284' if is_risky_cleartext else 'CWE-200',
                cvss=cvss,
                location=f'{host}:{port}',
                port=int(port),
                protocol='tcp',
                code_reachable=True,
                remediation_hint=(
                    'Bind internal services to localhost/private VLAN and require authentication/TLS.'
                    if is_risky_cleartext
                    else 'Verify port exposure aligns with firewall policy.'
                ),
                evidence=banner or f'TCP/{port} open',
            ))
        except OSError:
            continue
        finally:
            sock.close()

    return findings


def ingest_cyclonedx_sbom(sbom_data: dict[str, Any], *, asset: str = 'sbom-app', location: str = 'sbom.cdx.json') -> list[dict[str, Any]]:
    """Parse CycloneDX JSON SBOM components and cross-check against vulnerability advisories."""
    findings: list[dict[str, Any]] = []
    components = sbom_data.get('components') or []
    for comp in components:
        if not isinstance(comp, dict):
            continue
        name = str(comp.get('name', '')).strip()
        version = str(comp.get('version', '')).strip()
        if not name or not version:
            continue
        findings.extend(_check_dependency(
            scanner='aegis_cyclonedx_sbom',
            asset=asset,
            pkg_name=name,
            version_str=version,
            location=f'{location}#{name}@{version}',
            imported_modules=None,
        ))
    return findings


def ingest_external_findings(payload: dict[str, Any], *, asset: str = 'imported-asset') -> list[dict[str, Any]]:
    """Normalize SARIF 2.1.0, CycloneDX SBOM, or generic scanner JSON into canonical findings."""
    if payload.get('bomFormat') == 'CycloneDX' or 'components' in payload:
        return ingest_cyclonedx_sbom(payload, asset=asset)

    # SARIF 2.1.0 ingestion
    if 'runs' in payload and isinstance(payload['runs'], list):
        normalized: list[dict[str, Any]] = []
        for run in payload['runs']:
            tool_name = run.get('tool', {}).get('driver', {}).get('name', 'sarif-scanner')
            for res in run.get('results', []):
                rule_id = res.get('ruleId', 'SARIF-RULE')
                msg = res.get('message', {}).get('text', rule_id)
                level = str(res.get('level', 'warning')).lower()
                sev_map = {'error': 'high', 'warning': 'medium', 'note': 'low', 'none': 'informational'}
                locs = res.get('locations') or []
                loc_str = ''
                if locs:
                    phys = locs[0].get('physicalLocation', {})
                    uri = phys.get('artifactLocation', {}).get('uri', '')
                    line = phys.get('region', {}).get('startLine', '')
                    loc_str = f'{uri}:{line}' if line else uri
                cves = re.findall(r'CVE-\d{4}-\d{4,7}', f'{rule_id} {msg}', re.IGNORECASE)
                normalized.append(_make_finding(
                    scanner=f'sarif:{tool_name}',
                    asset=asset,
                    title=f'{rule_id}: {msg[:100]}',
                    description=msg,
                    severity=sev_map.get(level, 'medium'),
                    category='external_sarif',
                    cves=cves,
                    location=loc_str,
                    code_reachable=True,
                ))
        return normalized

    # Generic list of findings
    items = payload.get('findings') or payload.get('vulnerabilities') or []
    normalized = []
    for item in items:
        if not isinstance(item, dict):
            continue
        normalized.append(_make_finding(
            scanner=str(item.get('scanner') or item.get('tool') or 'external_scanner'),
            asset=str(item.get('asset') or asset),
            title=str(item.get('title') or item.get('name') or 'Imported vulnerability'),
            description=str(item.get('description') or ''),
            severity=str(item.get('severity') or 'medium'),
            category=str(item.get('category') or 'external'),
            cves=item.get('cves') or item.get('cve') or [],
            cwe=str(item.get('cwe') or ''),
            cvss=item.get('cvss'),
            location=str(item.get('location') or ''),
            package_name=item.get('package_name'),
            installed_version=item.get('installed_version'),
            fixed_version=item.get('fixed_version'),
            code_reachable=item.get('code_reachable'),
            remediation_hint=str(item.get('remediation_hint') or ''),
        ))
    return normalized


def compute_dedup_fingerprint(finding: dict[str, Any]) -> str:
    """Compute semantic fingerprint to merge duplicate findings across scanners."""
    asset = str(finding.get('asset', '')).lower().strip()
    cves = ','.join(sorted(c.upper() for c in (finding.get('cves') or [])))
    pkg = str(finding.get('package_name') or '').lower().strip()
    loc = str(finding.get('location') or '').split('#')[0].strip().lower()
    if pkg and cves:
        key_basis = f'{asset}|pkg|{pkg}|{cves}'
    elif cves:
        key_basis = f'{asset}|cve|{cves}|{loc}'
    else:
        cwe = str(finding.get('cwe') or '').upper()
        norm_title = re.sub(r'\s+', ' ', str(finding.get('title', '')).lower()).strip()
        key_basis = f'{asset}|{finding.get("category", "")}|{cwe}|{loc}|{norm_title}'
    return hashlib.sha256(key_basis.encode('utf-8')).hexdigest()[:16]


def deduplicate_findings(raw_findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Collapse fragmented/duplicate detections into one trustworthy inventory."""
    merged: dict[str, dict[str, Any]] = {}
    sev_order = {'critical': 5, 'high': 4, 'medium': 3, 'low': 2, 'informational': 1, 'unclassified': 0}

    for item in raw_findings:
        fp = compute_dedup_fingerprint(item)
        if fp not in merged:
            entry = dict(item)
            entry['fingerprint'] = fp
            entry['sources'] = [item['scanner']]
            entry['corroboration_count'] = 1
            entry['duplicate_occurrences'] = 1
            merged[fp] = entry
        else:
            existing = merged[fp]
            existing['duplicate_occurrences'] += 1
            if item['scanner'] not in existing['sources']:
                existing['sources'].append(item['scanner'])
                existing['corroboration_count'] = len(existing['sources'])
            if sev_order.get(item['severity'], 0) > sev_order.get(existing['severity'], 0):
                existing['severity'] = item['severity']
            if item.get('cvss') and (existing.get('cvss') is None or item['cvss'] > existing['cvss']):
                existing['cvss'] = item['cvss']
            if item.get('code_reachable') is True:
                existing['code_reachable'] = True
            if not existing.get('fixed_version') and item.get('fixed_version'):
                existing['fixed_version'] = item['fixed_version']
            existing['cves'] = sorted(set(existing.get('cves', [])) | set(item.get('cves', [])))
            existing['prompt_injection_flags'] = sorted(
                set(existing.get('prompt_injection_flags', [])) | set(item.get('prompt_injection_flags', []))
            )

    deduped = list(merged.values())
    stats = {
        'raw_count': len(raw_findings),
        'deduplicated_count': len(deduped),
        'duplicates_eliminated': max(0, len(raw_findings) - len(deduped)),
    }
    return deduped, stats
