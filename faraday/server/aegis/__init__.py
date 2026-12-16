"""AEGIS — Autonomous Explainable Guarded Intelligent Security for Faraday."""

from faraday.server.aegis.intelligence import benchmark_against_cvss, compute_aegis_risk
from faraday.server.aegis.safety import check_least_privilege, sanitize_untrusted_text, validate_scan_target

__all__ = [
    'benchmark_against_cvss',
    'check_least_privilege',
    'compute_aegis_risk',
    'sanitize_untrusted_text',
    'validate_scan_target',
]
