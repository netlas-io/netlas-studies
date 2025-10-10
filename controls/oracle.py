"""
Oracle Database Security Controls
Based on Oracle security guidelines
"""

from typing import Dict, Any

CONTROL_KEYS = [
    'oracle_auth',
    'oracle_version',
    'oracle_listener_services',
    'oracle_service_versions',
    'oracle_default_port',
    'oracle_error_verbosity',
    'oracle_encryption_enforced'
]


def evaluate(norm: Dict[str, Any]) -> Dict[str, Any]:
    """
    Evaluate Oracle security controls.
    """
    raw = norm.get('_raw', {})
    oracle_data = raw.get('oracle', {})
    
    result = {}
    
    # 1. Authentication Required (CRITICAL)
    handshake = oracle_data.get('handshake', {})
    refuse_error = handshake.get('refuse_error_raw', '')
    accept_version = handshake.get('accept_version', 0)
    
    if accept_version > 0:
        result['control_oracle_auth'] = 'FAIL'
        result['evidence_oracle_auth'] = f'Connection accepted with version {accept_version}'
    elif refuse_error and 'ERR=12504' in refuse_error:
        result['control_oracle_auth'] = 'PASS'
        result['evidence_oracle_auth'] = 'Connection refused - authentication required'
    elif refuse_error:
        result['control_oracle_auth'] = 'FAIL'
        result['evidence_oracle_auth'] = f'Service accessible: {refuse_error[:100]}'
    else:
        result['control_oracle_auth'] = 'FAIL'
        result['evidence_oracle_auth'] = 'Handshake succeeded without authentication'
    
    # 2. Version Hidden (MEDIUM)
    refuse_version = handshake.get('refuse_version', '')
    vsnnum = ''
    if refuse_error and 'VSNNUM=' in refuse_error:
        vsnnum = refuse_error.split('VSNNUM=')[1].split(')')[0]
    
    if refuse_version and refuse_version != '0.0.0.0.0':
        result['control_oracle_version'] = 'FAIL'
        result['evidence_oracle_version'] = f'Version exposed: {refuse_version}'
    elif vsnnum and vsnnum != '0':
        result['control_oracle_version'] = 'FAIL'
        result['evidence_oracle_version'] = f'Version number exposed: {vsnnum}'
    else:
        result['control_oracle_version'] = 'PASS'
        result['evidence_oracle_version'] = 'Version information hidden'
    
    # 3. Listener Services Restricted (CRITICAL)
    if refuse_error and len(refuse_error) > 200:
        result['control_oracle_listener_services'] = 'FAIL'
        result['evidence_oracle_listener_services'] = 'Detailed listener information exposed'
    elif refuse_error and 'ERR=12504' in refuse_error:
        result['control_oracle_listener_services'] = 'PASS'
        result['evidence_oracle_listener_services'] = 'Listener properly restricted'
    elif accept_version > 0:
        result['control_oracle_listener_services'] = 'FAIL'
        result['evidence_oracle_listener_services'] = 'Listener accepted connection'
    else:
        result['control_oracle_listener_services'] = 'UNKNOWN'
        result['evidence_oracle_listener_services'] = 'Listener status unclear'
    
    # 4. Service Versions Hidden (HIGH)
    nsn_versions = handshake.get('nsn_service_versions', {})
    if nsn_versions:
        exposed_services = list(nsn_versions.keys())
        result['control_oracle_service_versions'] = 'FAIL'
        result['evidence_oracle_service_versions'] = f'Service versions exposed: {", ".join(exposed_services)}'
    else:
        result['control_oracle_service_versions'] = 'PASS'
        result['evidence_oracle_service_versions'] = 'Service version information hidden'
    
    # 5. Default Port Not Exposed (LOW)
    port = norm.get('port')
    if port == 1521:
        result['control_oracle_default_port'] = 'FAIL'
        result['evidence_oracle_default_port'] = 'Using default port 1521'
    elif port:
        result['control_oracle_default_port'] = 'PASS'
        result['evidence_oracle_default_port'] = f'Using non-default port {port}'
    else:
        result['control_oracle_default_port'] = 'UNKNOWN'
        result['evidence_oracle_default_port'] = 'Port information missing'
    
    # 6. Error Verbosity Restricted (LOW-MEDIUM)
    if refuse_error and ('ORA-' in refuse_error or 'ERROR_STACK' in refuse_error):
        result['control_oracle_error_verbosity'] = 'FAIL'
        result['evidence_oracle_error_verbosity'] = 'Detailed Oracle error codes exposed'
    elif refuse_error:
        result['control_oracle_error_verbosity'] = 'PASS'
        result['evidence_oracle_error_verbosity'] = 'Minimal error information'
    else:
        result['control_oracle_error_verbosity'] = 'PASS'
        result['evidence_oracle_error_verbosity'] = 'No error details exposed'
    
    # 7. Encryption Enforced (MEDIUM)
    # --- Encryption Enforced (MEDIUM) ---
    refuse_error = handshake.get("refuse_error_raw", "") or ""
    refuse_reason_app = handshake.get("refuse_reason_app", "")

    if "SECURE" in refuse_error.upper() or "ENCRYPT" in refuse_error.upper():
        result["control_oracle_encryption_enforced"] = "PASS"
        result["evidence_oracle_encryption_enforced"] = f"Encryption-related refusal: {refuse_error[:120]}"
    elif refuse_reason_app == "0x22":
        result["control_oracle_encryption_enforced"] = "UNKNOWN"
        result["evidence_oracle_encryption_enforced"] = "Connection refused (0x22) — ambiguous, not clear if due to encryption"
    else:
        result["control_oracle_encryption_enforced"] = "FAIL"
        result["evidence_oracle_encryption_enforced"] = "No encryption-related evidence in handshake"

    
    return result
