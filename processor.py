"""
Main data processor for database security analysis.
Normalizes Netlas data and applies security controls with final risk labeling.
NO FILTERS: keeps every parsed line (except invalid JSON).
"""
import netlas
import json
import hashlib
import pandas as pd
from typing import Dict, Any
from datetime import datetime
from tqdm import tqdm
import requests

# Import all control modules
from controls.mongodb import evaluate as mongodb_evaluate, CONTROL_KEYS as MONGODB_CONTROLS
from controls.elasticsearch import evaluate as elasticsearch_evaluate, CONTROL_KEYS as ELASTICSEARCH_CONTROLS
from controls.mysql import evaluate as mysql_evaluate, CONTROL_KEYS as MYSQL_CONTROLS
from controls.mssql import evaluate as mssql_evaluate, CONTROL_KEYS as MSSQL_CONTROLS
from controls.oracle import evaluate as oracle_evaluate, CONTROL_KEYS as ORACLE_CONTROLS
from controls.postgres import evaluate as postgres_evaluate, CONTROL_KEYS as POSTGRES_CONTROLS


CONTROL_SEVERITIES = {
    # MongoDB
    'mongodb_auth': 'CRITICAL',
    'mongodb_admin_db': 'CRITICAL',
    'mongodb_version': 'MEDIUM',
    'mongodb_build_info': 'MEDIUM',
    'mongodb_default_port': 'LOW',

    # Elasticsearch
    'elasticsearch_authentication': 'CRITICAL',
    'elasticsearch_cluster_state': 'CRITICAL',
    'elasticsearch_tls': 'HIGH',
    'elasticsearch_version_hidden': 'MEDIUM',
    'elasticsearch_node_roles': 'MEDIUM',
    'elasticsearch_default_port_es': 'LOW',
    'elasticsearch_internal_ip': 'LOW',

    # MySQL
    'mysql_auth': 'CRITICAL',
    'mysql_tls': 'HIGH',
    'mysql_version': 'MEDIUM',
    'mysql_secure_auth': 'MEDIUM',
    'mysql_local_infile': 'MEDIUM',
    'mysql_error_verbosity': 'MEDIUM',
    'mysql_default_port': 'LOW',
    'mysql_host_restriction': 'MEDIUM',

    # MSSQL
    'mssql_auth': 'CRITICAL',
    'mssql_encrypt_mode': 'HIGH',
    'mssql_certificate_trusted': 'MEDIUM',
    'mssql_certificate_valid': 'MEDIUM',
    'mssql_version': 'MEDIUM',
    'mssql_default_port': 'LOW',
    'mssql_protocol_version': 'MEDIUM',

    # Oracle
    'oracle_auth': 'CRITICAL',
    'oracle_listener_services': 'CRITICAL',
    'oracle_service_versions': 'HIGH',
    'oracle_encryption_enforced': 'MEDIUM',
    'oracle_version': 'MEDIUM',
    'oracle_error_verbosity': 'MEDIUM',
    'oracle_default_port': 'LOW',

    # PostgreSQL
    'postgres_auth': 'CRITICAL',
    'postgres_tls': 'HIGH',
    'postgres_protocol_restricted': 'MEDIUM',
    'postgres_version': 'MEDIUM',
    'postgres_error_verbosity': 'MEDIUM',
    'postgres_default_port': 'LOW'
}


ALL_CONTROL_KEYS = list(set(
    [f'control_{k}' for k in MONGODB_CONTROLS] +
    [f'control_{k}' for k in ELASTICSEARCH_CONTROLS] +
    [f'control_{k}' for k in MYSQL_CONTROLS] +
    [f'control_{k}' for k in MSSQL_CONTROLS] +
    [f'control_{k}' for k in ORACLE_CONTROLS] +
    [f'control_{k}' for k in POSTGRES_CONTROLS]
))

def _safe_get(obj: Any, key: str, default=None):
    return obj.get(key, default) if isinstance(obj, dict) else default

def normalize(raw: Dict[str, Any]) -> Dict[str, Any]:
    """
    Normalize a raw Netlas record into a standard format.
    - If 'data' is missing or not a dict, fall back to 'raw'.
    - Never raises; fills blanks where missing.
    """
    data = _safe_get(raw, 'data', None)
    if not isinstance(data, dict):
        
        data = raw if isinstance(raw, dict) else {}

    result = {
        'service': (_safe_get(data, 'protocol', '') or _safe_get(raw, 'protocol', '') or '').strip(),
        'ip': (_safe_get(data, 'ip', '') or _safe_get(raw, 'ip', '') or ''),
        'host': _safe_get(data, 'host', '') or _safe_get(raw, 'host', '') or (_safe_get(data, 'ip', '') or _safe_get(raw, 'ip', '')),
        'port': _safe_get(data, 'port', _safe_get(raw, 'port', '')),
        'uri': _safe_get(data, 'uri', _safe_get(raw, 'uri', '')),
        'country': '',
        'city': '',
        'isp': _safe_get(data, 'isp', _safe_get(raw, 'isp', '')) or '',
        'asn': '',
        'tz': '',
        'scan_date': _safe_get(data, 'scan_date', _safe_get(raw, 'scan_date', _safe_get(raw, '@timestamp', ''))) or '',
        'last_updated': _safe_get(data, 'last_updated', _safe_get(raw, 'last_updated', _safe_get(raw, '@timestamp', ''))) or '',
        'banner_raw': '',
        'banner_sha256': '',
        '_raw': data  # keep what we used
    }

    # Geo info
    geo = _safe_get(data, 'geo', _safe_get(raw, 'geo', {}))
    if isinstance(geo, dict):
        result['country'] = geo.get('country', '') or ''
        result['city'] = geo.get('city', '') or ''
        result['tz'] = geo.get('tz', '') or ''

    # ASN info
    whois = _safe_get(data, 'whois', _safe_get(raw, 'whois', {}))
    if isinstance(whois, dict) and 'asn' in whois:
        asn_info = whois['asn']
        if isinstance(asn_info, dict):
            asn_num = asn_info.get('number', [])
            if isinstance(asn_num, list) and asn_num:
                result['asn'] = asn_num[0]
            else:
                result['asn'] = str(asn_num) if asn_num else ''

    
    service = (result['service'] or '').strip().lower()
    try:
        if service == 'mongodb':
            mongodb_data = _safe_get(data, 'mongodb', {})
            if isinstance(mongodb_data, dict):
                result['banner_raw'] = str(mongodb_data.get('banner', '') or '')
                result['banner_sha256'] = str(mongodb_data.get('banner_sha256', '') or '')
        elif service == 'elasticsearch':
            es_data = _safe_get(data, 'elasticsearch', {})
            if isinstance(es_data, dict):
                main_resp = _safe_get(es_data, 'elastic_search_main', {})
                if isinstance(main_resp, dict):
                    response_json = _safe_get(main_resp, 'response_json', {})
                    if isinstance(response_json, dict):
                        banner_parts = []
                        if isinstance(response_json.get('version'), dict):
                            banner_parts.append(f"Version: {response_json['version'].get('number', '')}")
                        if 'cluster_name' in response_json:
                            banner_parts.append(f"Cluster: {response_json.get('cluster_name', '')}")
                        result['banner_raw'] = '\n'.join([p for p in banner_parts if p])
                        if result['banner_raw']:
                            result['banner_sha256'] = hashlib.sha256(result['banner_raw'].encode()).hexdigest()
        elif service == 'mysql':
            mysql_data = _safe_get(data, 'mysql', {})
            if isinstance(mysql_data, dict):
                result['banner_raw'] = str(mysql_data.get('banner', '') or '')
                result['banner_sha256'] = str(mysql_data.get('banner_sha256', '') or '')
        elif service == 'mssql':
            mssql_data = _safe_get(data, 'mssql', {})
            if isinstance(mssql_data, dict):
                result['banner_raw'] = str(mssql_data.get('banner', '') or '')
                result['banner_sha256'] = str(mssql_data.get('banner_sha256', '') or '')
        elif service == 'oracle':
            oracle_data = _safe_get(data, 'oracle', {})
            if isinstance(oracle_data, dict):
                result['banner_raw'] = str(oracle_data.get('banner', '') or '')
                result['banner_sha256'] = str(oracle_data.get('banner_sha256', '') or '')
        elif service in ('postgres', 'postgresql'):
            postgres_data = _safe_get(data, 'postgres', {})
            if isinstance(postgres_data, dict):
                result['banner_raw'] = str(postgres_data.get('banner', '') or '')
                result['banner_sha256'] = str(postgres_data.get('banner_sha256', '') or '')
    except Exception:
        # never skip the row due to banner errors
        result['banner_raw'] = result.get('banner_raw', '') or ''
        result['banner_sha256'] = result.get('banner_sha256', '') or ''

    return result


def calculate_weighted_score(controls: Dict[str, str]) -> float:
    """Calculate weighted failure score for a record (unchanged)."""
    score = 0
    for control_key, result in controls.items():
        if result == 'FAIL':
            control_name = control_key.replace('control_', '')
            severity = CONTROL_SEVERITIES.get(control_name, 'MEDIUM')
            if severity == 'CRITICAL':
                score += 10
            elif severity == 'HIGH':
                score += 5
            elif severity == 'MEDIUM':
                score += 2
            elif severity == 'LOW':
                score += 1
    return score






def process_netlas_to_csv(query: str,
                          csv_path: str,
                          summary_json_path: str,
                          size: int = 1000,
                          use_all: bool = False,
                          api_key: str = None,
                          fields: str = None) -> None:
    """
    Stream records directly from Netlas API and process them into CSV & summary.
    - Keeps every parsed JSON (no filtering), only skips malformed JSON lines.
    """

    # 1) Connect
    if api_key:
        conn = netlas.Netlas(api_key)
    else:
        api_key = netlas.helpers.get_api_key()
        conn = netlas.Netlas(api_key)

    # 2) Choose fields (MUST pass something to avoid 500s)
    fields_to_use = fields if (fields and fields.strip()) else "*"

    rows = []
    skipped = {'malformed_json_lines': 0}

    # 3) Build iterator correctly
    try:
        if use_all:
            
            iterator = conn.download_all(query, fields="*")
        else:
            iterator = conn.download(query, fields="*", size=size)
    except Exception as e:
        # Construction-time errors (rare). Print as much as possible.
        print("❌ Failed to create Netlas iterator:", repr(e))
        raise

    print("Streaming records from Netlas (no filtering)...")

    # 4) Iterate with HTTP error handling (errors can occur mid-iteration)
    try:
        for r in tqdm(iterator, desc="Parsing & Controls", unit="lines", ascii=True):
            try:
                raw = json.loads(r.decode("utf-8"))
            except Exception:
                skipped['malformed_json_lines'] += 1
                continue

            if not isinstance(raw, dict):
                raw = {}

            norm = normalize(raw)

            service = (norm.get('service') or '').strip().lower()
            controls = {}
            try:
                if service == 'mongodb':
                    controls = mongodb_evaluate(norm)
                elif service == 'elasticsearch':
                    controls = elasticsearch_evaluate(norm)
                elif service == 'mysql':
                    controls = mysql_evaluate(norm)
                elif service == 'mssql':
                    controls = mssql_evaluate(norm)
                elif service == 'oracle':
                    controls = oracle_evaluate(norm)
                elif service in ('postgres', 'postgresql'):
                    controls = postgres_evaluate(norm)
            except Exception:
                controls = {}

            # Fill any missing controls for consistent columns
            for key in ALL_CONTROL_KEYS:
                if key not in controls:
                    controls[key] = 'NA'
                    evidence_key = key.replace('control_', 'evidence_')
                    if evidence_key not in controls:
                        controls[evidence_key] = ''

            norm.update(controls)

            control_results = {k: v for k, v in controls.items() if k.startswith('control_')}
            failed_controls = [k for k, v in control_results.items() if v == 'FAIL']
            norm['fail_count'] = len(failed_controls)
            norm['fail_list'] = ','.join([k.replace('control_', '') for k in failed_controls])

            norm['crit_count'] = sum(
                1 for k, v in control_results.items()
                if v == 'FAIL' and CONTROL_SEVERITIES.get(k.replace('control_', ''), '') == 'CRITICAL'
            )
            norm['high_count'] = sum(
                1 for k, v in control_results.items()
                if v == 'FAIL' and CONTROL_SEVERITIES.get(k.replace('control_', ''), '') == 'HIGH'
            )
            norm['med_count'] = sum(
                1 for k, v in control_results.items()
                if v == 'FAIL' and CONTROL_SEVERITIES.get(k.replace('control_', ''), '') == 'MEDIUM'
            )
            norm['low_count'] = sum(
                1 for k, v in control_results.items()
                if v == 'FAIL' and CONTROL_SEVERITIES.get(k.replace('control_', ''), '') == 'LOW'
            )

            norm['weighted_score'] = calculate_weighted_score(control_results)

            rows.append(norm)

    except requests.exceptions.HTTPError as e:
        # Catch mid-stream HTTP failures and show body
        print("❌ Netlas HTTP error during streaming")
        if e.response is not None:
            print(f"Status code: {e.response.status_code}")
            try:
                print("Response JSON:", e.response.json())
            except Exception:
                print("Response text:", e.response.text[:1000])
        raise
    except Exception as e:
        print("❌ Unexpected streaming error:", repr(e))
        raise

    if not rows:
        raise ValueError("No valid rows parsed from Netlas (all lines malformed?).")

    print(f"Parsed {len(rows)} rows (kept everything except malformed JSON).")

    df = pd.DataFrame(rows)

    # Risk labeling (unchanged)
    risk_labels = []
    for _, row in tqdm(df.iterrows(), total=len(df), desc="Risk Labeling", unit="rows", ascii=True):
        try:
            controls = {k: v for k, v in row.items()
                        if k.startswith('control_') and pd.notna(v) and v != 'NA'}
            if not controls:
                risk_labels.append('LOW')
                continue
            total_controls = len(controls)
            failed_controls = sum(1 for v in controls.values() if v == 'FAIL')
            failure_rate = (failed_controls / total_controls) * 100 if total_controls > 0 else 0
            if failure_rate > 90:
                risk_labels.append('CRITICAL')
            elif failure_rate > 70:
                risk_labels.append('HIGH')
            elif failure_rate > 40:
                risk_labels.append('MEDIUM')
            else:
                risk_labels.append('LOW')
        except Exception:
            risk_labels.append('LOW')
    df['risk_label'] = pd.Series(risk_labels, index=df.index)

    df.to_csv(csv_path, index=False)
    print(f"Saved processed data: {csv_path}")

    summary = {
        'total': len(df),
        'timestamp': datetime.utcnow().isoformat(),
        'query': query,
        'batch_size': size,
        'services': df['service'].value_counts(dropna=False).to_dict(),
        'skipped': skipped
    }

    control_cols = [col for col in df.columns if col.startswith('control_')]
    for col in control_cols:
        value_counts = df[col].value_counts()
        summary[f"{col}_PASS"] = int(value_counts.get('PASS', 0))
        summary[f"{col}_FAIL"] = int(value_counts.get('FAIL', 0))
        summary[f"{col}_NA"] = int(value_counts.get('NA', 0))
        summary[f"{col}_UNKNOWN"] = int(value_counts.get('UNKNOWN', 0))

    risk_counts = df['risk_label'].value_counts()
    summary['critical_risk'] = int(risk_counts.get('CRITICAL', 0))
    summary['high_risk'] = int(risk_counts.get('HIGH', 0))
    summary['medium_risk'] = int(risk_counts.get('MEDIUM', 0))
    summary['low_risk'] = int(risk_counts.get('LOW', 0))

    total_records = len(df)
    if total_records > 0:
        summary['critical_risk_pct'] = round((summary['critical_risk'] / total_records) * 100, 2)
        summary['high_risk_pct'] = round((summary['high_risk'] / total_records) * 100, 2)
        summary['medium_risk_pct'] = round((summary['medium_risk'] / total_records) * 100, 2)
        summary['low_risk_pct'] = round((summary['low_risk'] / total_records) * 100, 2)

    if 'weighted_score' in df.columns:
        summary['score_stats'] = {
            'min': float(df['weighted_score'].min()),
            'max': float(df['weighted_score'].max()),
            'mean': round(float(df['weighted_score'].mean()), 2),
            'median': float(df['weighted_score'].median()),
            'std': round(float(df['weighted_score'].std()), 2) if len(df) > 1 else 0.0
        }

    if 'fail_count' in df.columns:
        summary['fail_count_stats'] = {
            'min': int(df['fail_count'].min()),
            'max': int(df['fail_count'].max()),
            'mean': round(float(df['fail_count'].mean()), 2),
            'median': float(df['fail_count'].median())
        }

    if df['fail_list'].notna().any():
        fail_patterns = df[df['fail_list'] != '']['fail_list'].value_counts().head(10)
        summary['top_failure_patterns'] = fail_patterns.to_dict()

    with open(summary_json_path, 'w') as f:
        json.dump(summary, f, indent=2)

    print(f"\nRisk Distribution:")
    print(f"CRITICAL: {summary['critical_risk']} ({summary.get('critical_risk_pct', 0)}%)")
    print(f"HIGH:     {summary['high_risk']} ({summary.get('high_risk_pct', 0)}%)")
    print(f"MEDIUM:   {summary['medium_risk']} ({summary.get('medium_risk_pct', 0)}%)")
    print(f"LOW:      {summary['low_risk']} ({summary.get('low_risk_pct', 0)}%)")

    if 'fail_count_stats' in summary:
        print(f"\nFailure Statistics:")
        print(f"Min failures: {summary['fail_count_stats']['min']}")
        print(f"Max failures: {summary['fail_count_stats']['max']}")
        print(f"Avg failures: {summary['fail_count_stats']['mean']}")
