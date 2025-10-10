"""
PostgreSQL Security Controls (improved)
Based on PostgreSQL security guidelines and actual Netlas raw fields
"""

from typing import Dict, Any

CONTROL_KEYS = [
    'postgres_auth',
    'postgres_tls',
    'postgres_version',
    'postgres_default_port',
    'postgres_error_verbosity',
    'postgres_protocol_restricted'
]

def evaluate(norm: Dict[str, Any]) -> Dict[str, Any]:
    raw = norm.get('_raw', {})
    postgres_data = raw.get('postgres', {}) or {}

    result = {}

    # --- 1. Authentication Required (CRITICAL) ---
    startup_error = postgres_data.get('startup_error', {})
    protocol_error = postgres_data.get('protocol_error', {})
    banner = postgres_data.get('banner', '') or ''

    startup_msg = startup_error.get('message', '') if isinstance(startup_error, dict) else ''
    protocol_msg = protocol_error.get('message', '') if isinstance(protocol_error, dict) else ''

    if "no PostgreSQL user name specified" in startup_msg:
        result['control_postgres_auth'] = 'PASS'
        result['evidence_postgres_auth'] = startup_msg
    elif protocol_msg:
        result['control_postgres_auth'] = 'PASS'
        result['evidence_postgres_auth'] = protocol_msg
    elif "SupportedVersions:" in banner:
        result['control_postgres_auth'] = 'FAIL'
        result['evidence_postgres_auth'] = "Banner exposed without requiring auth"
    else:
        result['control_postgres_auth'] = 'UNKNOWN'
        result['evidence_postgres_auth'] = "Authentication status unclear"

    # --- 2. TLS/SSL Enabled (HIGH) ---
    is_ssl = postgres_data.get('is_ssl', None)

    if is_ssl is True:
        result['control_postgres_tls'] = 'PASS'
        result['evidence_postgres_tls'] = 'SSL/TLS enabled'
    elif is_ssl is False:
        result['control_postgres_tls'] = 'FAIL'
        result['evidence_postgres_tls' ] = 'SSL/TLS not enabled'
    else:
        # Fallback: check banner text
        if "SSL" in banner or "TLS" in banner:
            result['control_postgres_tls'] = 'PASS'
            result['evidence_postgres_tls'] = f"Banner indicates TLS: {banner[:80]}"
        else:
            result['control_postgres_tls'] = 'UNKNOWN'
            result['evidence_postgres_tls'] = 'SSL/TLS status not found'

    # --- 3. Version Hidden (MEDIUM) ---
    supported_versions = postgres_data.get('supported_versions', '') or ''

    if "server supports" in supported_versions:
        result['control_postgres_version'] = 'FAIL'
        result['evidence_postgres_version'] = supported_versions
    else:
        result['control_postgres_version'] = 'PASS'
        result['evidence_postgres_version'] = 'Version information hidden'

    # --- 4. Default Port Not Exposed (LOW) ---
    port = norm.get('port')
    if str(port) == "5432":
        result['control_postgres_default_port'] = 'FAIL'
        result['evidence_postgres_default_port'] = 'Using default port 5432'
    elif port:
        result['control_postgres_default_port'] = 'PASS'
        result['evidence_postgres_default_port'] = f'Using non-default port {port}'
    else:
        result['control_postgres_default_port'] = 'UNKNOWN'
        result['evidence_postgres_default_port'] = 'Port information missing'

    # --- 5. Error Verbosity Restricted (MEDIUM) ---
    error_fields = []
    for err in (startup_error, protocol_error):
        if isinstance(err, dict):
            error_fields.extend([
                err.get('file', ''), 
                err.get('line', ''), 
                err.get('routine', '')
            ])
    error_fields = [e for e in error_fields if e]

    if error_fields:
        result['control_postgres_error_verbosity'] = 'FAIL'
        result['evidence_postgres_error_verbosity'] = f"Detailed errors exposed: {', '.join(error_fields[:3])}"
    elif startup_msg or protocol_msg:
        result['control_postgres_error_verbosity'] = 'PASS'
        result['evidence_postgres_error_verbosity'] = 'Only minimal error messages'
    else:
        result['control_postgres_error_verbosity'] = 'PASS'
        result['evidence_postgres_error_verbosity'] = 'No error details exposed'

    # --- 6. Protocol Restricted (MEDIUM) ---
    if "3.0 to 3.0" in supported_versions:
        result['control_postgres_protocol_restricted'] = 'PASS'
        result['evidence_postgres_protocol_restricted'] = "Only current protocol supported"
    elif any(v in supported_versions for v in ["1.0", "2.0"]):
        result['control_postgres_protocol_restricted'] = 'FAIL'
        result['evidence_postgres_protocol_restricted'] = f"Legacy protocols allowed: {supported_versions}"
    else:
        result['control_postgres_protocol_restricted'] = 'UNKNOWN'
        result['evidence_postgres_protocol_restricted'] = "Protocol support unclear"

    return result
