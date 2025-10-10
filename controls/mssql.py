"""
MSSQL Security Controls
Based on CIS SQL Server Benchmark
"""

from typing import Dict, Any
import re

CONTROL_KEYS = [
    'mssql_auth',
    'mssql_certificate_trusted',
    'mssql_version',
    'mssql_encrypt_mode',
    'mssql_certificate_valid',
    'mssql_default_port',
    'mssql_protocol_version'
]


def evaluate(norm: Dict[str, Any]) -> Dict[str, Any]:
    raw = norm.get('_raw', {}) or {}
    mssql_data = raw.get('mssql', {}) or {}
    certificate = raw.get('certificate', {}) or {}

    result = {}

    # 1. Authentication Enforced (CRITICAL)
    banner  = (mssql_data.get('banner')  or '') or ''
    version = (mssql_data.get('version') or '') or ''

    # Aggregate any error-ish text we can find
    err_text = " ".join(str(x) for x in [
        mssql_data.get('error'),
        mssql_data.get('error_message'),
        mssql_data.get('tds_error'),
        mssql_data.get('login_error'),
        mssql_data.get('prelogin_error'),
        banner,  
    ] if x).lower()

    # Clear evidence that authentication (or a security gate) is enforced
    deny_markers = [
        'login failed',
        'authentication failed',
        'requires authentication',
        'not associated with a trusted sql server connection',
        'is not allowed to access',
        'login is disabled',
        'the server requires encryption',   # gate before auth still means not anonymously usable
        'prelogin error',
        'sspi handshake failed',
        'cannot open database',
        'login timeout expired',
    ]

    # Evidence that we actually got *data* back without credentials (rare from Netlas probes)
    open_markers = [
        'loginack',          # TDS LoginAck indicates an accepted login/session
        'rowcount',          # results returned
        'query',             # query output
        'database name',     # any table/db listing text
        'master', 'tempdb', 'model', 'msdb'
    ]

    if any(m in err_text for m in deny_markers):
        result['control_mssql_auth'] = 'PASS'
        result['evidence_mssql_auth'] = f'Authentication/denial observed: {err_text[:200]}'
    elif any(m in err_text for m in open_markers):
        result['control_mssql_auth'] = 'FAIL'
        result['evidence_mssql_auth'] = f'Likely unauthenticated data exposure: {err_text[:200]}'
    else:
        # Seeing a banner/version alone doesn’t prove anonymous access.
        # Let version disclosure be handled by control_mssql_version.
        result['control_mssql_auth'] = 'UNKNOWN'
        result['evidence_mssql_auth'] = 'No clear auth success/denial evidence'


    # 2. Certificate Trusted (MEDIUM)
    if certificate:
        is_self_signed = certificate.get('signature', {}).get('self_signed', False)
        issuer_dn = certificate.get('issuer_dn', '') or ''
        if is_self_signed or 'Self_Signed' in issuer_dn or 'Self-Signed' in issuer_dn:
            result['control_mssql_certificate_trusted'] = 'FAIL'
            result['evidence_mssql_certificate_trusted'] = 'Self-signed certificate'
        else:
            result['control_mssql_certificate_trusted'] = 'PASS'
            result['evidence_mssql_certificate_trusted'] = 'CA-signed certificate'
    else:
        result['control_mssql_certificate_trusted'] = 'UNKNOWN'
        result['evidence_mssql_certificate_trusted'] = 'No certificate information'

    # 3. Version Hidden (MEDIUM)
    if version:
        result['control_mssql_version'] = 'FAIL'
        result['evidence_mssql_version'] = f'Version exposed: {version}'
    else:
        result['control_mssql_version'] = 'PASS'
        result['evidence_mssql_version'] = 'Version information hidden'

    # 4. Encrypt Mode Enforced (HIGH)
    encrypt_mode = mssql_data.get('encrypt_mode', '') or ''
    if encrypt_mode == 'ENCRYPT_ON':
        result['control_mssql_encrypt_mode'] = 'PASS'
        result['evidence_mssql_encrypt_mode'] = 'Encryption enforced'
    elif encrypt_mode in ['NOT_SUPPORTED', 'ENCRYPT_OFF']:
        result['control_mssql_encrypt_mode'] = 'FAIL'
        result['evidence_mssql_encrypt_mode'] = f'Encryption not enforced: {encrypt_mode}'
    elif encrypt_mode:
        result['control_mssql_encrypt_mode'] = 'FAIL'
        result['evidence_mssql_encrypt_mode'] = f'Encryption mode: {encrypt_mode}'
    else:
        result['control_mssql_encrypt_mode'] = 'UNKNOWN'
        result['evidence_mssql_encrypt_mode'] = 'Encryption mode unknown'

    # 5. Certificate Valid (MEDIUM)
    if certificate:
        signature = certificate.get('signature', {}) or {}
        if not signature.get('valid', False):
            result['control_mssql_certificate_valid'] = 'FAIL'
            result['evidence_mssql_certificate_valid'] = 'Invalid certificate signature'
        elif 'Fallback' in (certificate.get('subject_dn') or '') or 'Fallback' in (certificate.get('issuer_dn') or ''):
            result['control_mssql_certificate_valid'] = 'FAIL'
            result['evidence_mssql_certificate_valid'] = 'Fallback certificate in use'
        else:
            result['control_mssql_certificate_valid'] = 'PASS'
            result['evidence_mssql_certificate_valid'] = 'Valid certificate'
    else:
        result['control_mssql_certificate_valid'] = 'UNKNOWN'
        result['evidence_mssql_certificate_valid'] = 'No certificate to validate'

    # 6. Default Port Not Exposed (LOW)
    port = norm.get('port')
    if port == 1433 or str(port) == '1433':
        result['control_mssql_default_port'] = 'FAIL'
        result['evidence_mssql_default_port'] = 'Using default port 1433'
    elif port:
        result['control_mssql_default_port'] = 'PASS'
        result['evidence_mssql_default_port'] = f'Using non-default port {port}'
    else:
        result['control_mssql_default_port'] = 'UNKNOWN'
        result['evidence_mssql_default_port'] = 'Port information missing'

    # 7. Protocol Version Check (MEDIUM)
    def _find_tls_server_version(raw_obj: Dict[str, Any], mssql_obj: Dict[str, Any]):
        """
        Try multiple places to find ServerHello Version integer.
        Returns int(version) or None.
        """
        # 1) Structured fields in mssql_data
        for key in ('ServerHello', 'server_hello', 'tls', 'TLSLog', 'handshake', 'ClientHello'):
            candidate = mssql_obj.get(key)
            if isinstance(candidate, dict):
                v = candidate.get('Version') or candidate.get('version')
                if v:
                    try:
                        return int(v)
                    except Exception:
                        pass
            v_direct = mssql_obj.get('Version') or mssql_obj.get('version')
            if v_direct:
                try:
                    return int(v_direct)
                except Exception:
                    pass

        # 2) Top-level raw object
        for key in ('ServerHello', 'server_hello', 'tls', 'TLSLog', 'handshake', 'ClientHello'):
            candidate = raw_obj.get(key)
            if isinstance(candidate, dict):
                v = candidate.get('Version') or candidate.get('version')
                if v:
                    try:
                        return int(v)
                    except Exception:
                        pass
                server_hello = candidate.get('ServerHello') or candidate.get('server_hello')
                if isinstance(server_hello, dict):
                    v2 = server_hello.get('Version') or server_hello.get('version')
                    if v2:
                        try:
                            return int(v2)
                        except Exception:
                            pass

        # 3) Regex parse textual banners
        full_text_candidates = []
        if isinstance(mssql_obj.get('banner'), str):
            full_text_candidates.append(mssql_obj.get('banner'))
        if isinstance(raw_obj.get('banner'), str):
            full_text_candidates.append(raw_obj.get('banner'))
        for key in ('tls', 'TLSLog', 'handshake'):
            val = raw_obj.get(key)
            if isinstance(val, str):
                full_text_candidates.append(val)
            val2 = mssql_obj.get(key)
            if isinstance(val2, str):
                full_text_candidates.append(val2)

        pattern = re.compile(r"ServerHello[:\s\S]*?Version:\s*([0-9]+)", re.IGNORECASE)
        pattern_simple = re.compile(r"Version:\s*([0-9]{3,4})", re.IGNORECASE)

        for text in full_text_candidates:
            if not text:
                continue
            m = pattern.search(text)
            if m:
                try:
                    return int(m.group(1))
                except Exception:
                    pass
            m2 = pattern_simple.search(text)
            if m2:
                try:
                    return int(m2.group(1))
                except Exception:
                    pass

        return None

    version_num = _find_tls_server_version(raw, mssql_data)

    if version_num is not None:
        try:
            vn = int(version_num)
            if vn >= 771:
                result['control_mssql_protocol_version'] = 'PASS'
                result['evidence_mssql_protocol_version'] = f"Server negotiated TLS version {vn} (>= TLS 1.2)"
            else:
                result['control_mssql_protocol_version'] = 'FAIL'
                result['evidence_mssql_protocol_version'] = f"Weak TLS version {vn} (< TLS 1.2)"
        except Exception:
            result['control_mssql_protocol_version'] = 'UNKNOWN'
            result['evidence_mssql_protocol_version'] = f"Unparsable TLS version: {version_num}"
    else:
        result['control_mssql_protocol_version'] = 'UNKNOWN'
        result['evidence_mssql_protocol_version'] = "TLS version not found in available fields or banner"

    return result
