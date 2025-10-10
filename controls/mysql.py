"""
MySQL Security Controls
Based on CIS MySQL Benchmark (evidence-driven, network-only)
"""

from typing import Dict, Any

CONTROL_KEYS = [
    'mysql_auth',
    'mysql_tls',
    'mysql_version',
    'mysql_secure_auth',
    'mysql_local_infile',
    'mysql_error_verbosity',
    'mysql_default_port',
    'mysql_host_restriction'
]

def _has_auth_error(err: str) -> bool:
    if not err:
        return False
    err_l = err.lower()
    checks = [
        'access denied', 'authentication required', 'requires authentication',
        'not allowed to connect', 'not allowed to connect to', 'er_host_not_privileged',
        'is not allowed to connect'
    ]
    return any(p in err_l for p in checks)

def _is_verbose_error(err: str) -> bool:
    if not err:
        return False
    return len(err) > 200 or ('rawpackets' in err.lower() and len(err) > 50)

def evaluate(norm: Dict[str, Any]) -> Dict[str, Any]:
    raw = norm.get('_raw', {}) or {}
    mysql_data = raw.get('mysql', {}) or {}

    result: Dict[str, Any] = {}

    error_msg = (mysql_data.get('error_message') or mysql_data.get('error') or "") or ""
    error_id = (mysql_data.get('error_id') or "") or ""
    error_code = mysql_data.get('error_code')
    banner = (mysql_data.get('banner') or "") or ""
    server_version = mysql_data.get('server_version') or mysql_data.get('version') or ""
    capability_flags = mysql_data.get('capability_flags') or {}

    # 1. Authentication enforced (CRITICAL)
    if _has_auth_error(error_msg) or (str(error_id).lower() == 'er_host_not_privileged') or (error_code == 1130):
        result['control_mysql_auth'] = 'PASS'
        result['evidence_mysql_auth'] = f'Access denied / host restriction message: {error_msg[:200]}'
    elif server_version or banner:
        result['control_mysql_auth'] = 'FAIL'
        result['evidence_mysql_auth'] = 'Server banner or version accessible without authentication'
    else:
        result['control_mysql_auth'] = 'NA'
        result['evidence_mysql_auth'] = 'No authentication-related evidence available'

    # 2. TLS/SSL enabled (HIGH)
    ssl_keys = ['CLIENT_SSL', 'CLIENT_SECURE_CONNECTION', 'ssl', 'tls']
    ssl_present = False
    if isinstance(capability_flags, dict) and capability_flags:
        cap_keys_up = {k.upper(): v for k, v in capability_flags.items()}
        for k in ssl_keys:
            if k.upper() in cap_keys_up and cap_keys_up[k.upper()]:
                ssl_present = True
                break
        if ssl_present:
            result['control_mysql_tls'] = 'PASS'
            result['evidence_mysql_tls'] = 'SSL/TLS capability indicated in server capability flags'
        else:
            result['control_mysql_tls'] = 'FAIL'
            result['evidence_mysql_tls'] = 'Capability flags present but SSL/TLS capability not indicated'
    else:
        result['control_mysql_tls'] = 'NA'
        result['evidence_mysql_tls'] = 'No capability flags present to determine TLS support'

    # 3. Version disclosure (MEDIUM)
    if server_version and str(server_version).strip().lower() not in ('', 'none', 'null'):
        result['control_mysql_version'] = 'FAIL'
        result['evidence_mysql_version'] = f'Server version exposed: {server_version}'
    else:
        result['control_mysql_version'] = 'PASS'
        result['evidence_mysql_version'] = 'Server version not exposed'

    # 4. Secure auth plugin (MEDIUM)
    banner_l = banner.lower()
    auth_plugin = ""
    if 'authpluginname' in banner_l:
        try:
            parts = banner.split('AuthPluginName:')
            if len(parts) > 1:
                auth_plugin = parts[1].splitlines()[0].strip()
        except Exception:
            auth_plugin = ""
    else:
        if 'caching_sha2_password' in banner_l:
            auth_plugin = 'caching_sha2_password'
        elif 'mysql_native_password' in banner_l:
            auth_plugin = 'mysql_native_password'

    if auth_plugin:
        if 'caching_sha2_password' in auth_plugin.lower():
            result['control_mysql_secure_auth'] = 'PASS'
            result['evidence_mysql_secure_auth'] = f'Using modern auth plugin: {auth_plugin}'
        elif 'mysql_native_password' in auth_plugin.lower():
            result['control_mysql_secure_auth'] = 'FAIL'
            result['evidence_mysql_secure_auth'] = f'Using legacy auth plugin: {auth_plugin}'
        else:
            result['control_mysql_secure_auth'] = 'FAIL'
            result['evidence_mysql_secure_auth'] = f'Using auth plugin: {auth_plugin}'
    else:
        result['control_mysql_secure_auth'] = 'NA'
        result['evidence_mysql_secure_auth'] = 'Auth plugin not observable in network response'

    # 5. LOCAL INFILE disabled (MEDIUM)
    if isinstance(capability_flags, dict) and capability_flags:
        cap_up = {k.upper(): v for k, v in capability_flags.items()}
        if cap_up.get('CLIENT_LOCAL_FILES') or cap_up.get('CLIENT_LOCAL_FILE') or cap_up.get('CLIENT_LOCALFILES'):
            result['control_mysql_local_infile'] = 'FAIL'
            result['evidence_mysql_local_infile'] = 'CLIENT_LOCAL_FILES capability enabled'
        else:
            result['control_mysql_local_infile'] = 'PASS'
            result['evidence_mysql_local_infile'] = 'CLIENT_LOCAL_FILES not indicated in capability flags'
    else:
        result['control_mysql_local_infile'] = 'NA'
        result['evidence_mysql_local_infile'] = 'Capability flags not present to determine LOCAL INFILE'

    # 6. Error verbosity restricted (LOW)
    if error_msg:
        if _is_verbose_error(error_msg):
            result['control_mysql_error_verbosity'] = 'FAIL'
            result['evidence_mysql_error_verbosity'] = 'Verbose/long error message or raw packet dump detected'
        else:
            result['control_mysql_error_verbosity'] = 'PASS'
            result['evidence_mysql_error_verbosity'] = 'Short/minimal error message'
    else:
        result['control_mysql_error_verbosity'] = 'PASS'
        result['evidence_mysql_error_verbosity'] = 'No error message observed'

    # 7. Default port (LOW)
    port = norm.get('port')
    if port is None or str(port).strip() == '':
        result['control_mysql_default_port'] = 'NA'
        result['evidence_mysql_default_port'] = 'Port field missing'
    else:
        try:
            if int(port) == 3306:
                result['control_mysql_default_port'] = 'FAIL'
                result['evidence_mysql_default_port'] = 'Using default MySQL port 3306'
            else:
                result['control_mysql_default_port'] = 'PASS'
                result['evidence_mysql_default_port'] = f'Using non-default port {port}'
        except Exception:
            result['control_mysql_default_port'] = 'NA'
            result['evidence_mysql_default_port'] = f'Invalid port value: {port}'

    # 8. Host restriction enabled (MEDIUM)
    if _has_auth_error(error_msg) or str(error_id).lower() == 'er_host_not_privileged' or (error_code == 1130):
        result['control_mysql_host_restriction'] = 'PASS'
        result['evidence_mysql_host_restriction'] = f'Host restriction / access denied evidence: {error_msg[:200]}'
    elif error_msg:
        result['control_mysql_host_restriction'] = 'FAIL'
        result['evidence_mysql_host_restriction'] = f'Error present but not host-blocking: {error_msg[:200]}'
    else:
        result['control_mysql_host_restriction'] = 'NA'
        result['evidence_mysql_host_restriction'] = 'No error/host restriction evidence present'

    return result
