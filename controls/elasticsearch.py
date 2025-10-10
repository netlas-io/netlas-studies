"""
Elasticsearch Security Controls
Based on Elastic Stack security guidelines
"""

from typing import Dict, Any
import json

CONTROL_KEYS = [
    'elasticsearch_authentication',
    'elasticsearch_tls',
    'elasticsearch_cluster_state',
    'elasticsearch_version_hidden',
    'elasticsearch_default_port',
    'elasticsearch_internal_ip',
    'elasticsearch_node_roles'
]


def _as_dict(x):
    return x if isinstance(x, dict) else {}

def _json_or_dict(x):
    # Accept dict as-is; if string, try to parse JSON; else {}
    if isinstance(x, dict):
        return x
    if isinstance(x, str):
        try:
            obj = json.loads(x)
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}
    return {}

def _port_to_int(p):
    try:
        s = str(p).split('/')[0]  # cope with "9200/tcp"
        return int(s)
    except Exception:
        return None


def evaluate(norm: Dict[str, Any]) -> Dict[str, Any]:
    """
    Evaluate Elasticsearch security controls.
    Defensive against missing/variant shapes so we never raise.
    """
    result: Dict[str, Any] = {}

    raw = _as_dict(norm.get('_raw', {}))
    es_data = _as_dict(raw.get('elasticsearch', {}))

    main_block = _as_dict(es_data.get('elastic_search_main', {}))
    cluster_block = _as_dict(es_data.get('elastic_cluster', {}))

    main_resp = _as_dict(main_block.get('response_json', {}))
    cluster_resp = _as_dict(cluster_block.get('response_json', {}))

    # 1) Authentication (CRITICAL)
    main_err    = _as_dict(main_resp.get('error', {}))
    cluster_err = _as_dict(cluster_resp.get('error', {}))

    auth_required = False
    auth_evidence = ""

    if main_err.get('type') == 'security_exception':
        auth_required = True
        auth_evidence = "Main endpoint requires authentication"
    elif cluster_err.get('type') == 'security_exception':
        auth_required = True
        auth_evidence = "Cluster endpoint requires authentication"
    elif main_resp and ('version' in main_resp or 'tagline' in main_resp):
        auth_evidence = "Main endpoint accessible without authentication"
    elif cluster_resp and ('cluster_name' in cluster_resp or 'nodes' in cluster_resp):
        auth_evidence = "Cluster endpoint accessible without authentication"

    result['control_elasticsearch_authentication'] = 'PASS' if auth_required else ('FAIL' if auth_evidence else 'UNKNOWN')
    result['evidence_elasticsearch_authentication'] = auth_evidence or 'No evidence'

    # 2) TLS (HIGH)
    main_url = main_block.get('url', '') if isinstance(main_block.get('url', ''), str) else ''
    cluster_url = cluster_block.get('url', '') if isinstance(cluster_block.get('url', ''), str) else ''
    if main_url.startswith('https://') or cluster_url.startswith('https://'):
        result['control_elasticsearch_tls'] = 'PASS'
        result['evidence_elasticsearch_tls'] = 'HTTPS URLs detected'
    elif main_url.startswith('http://') or cluster_url.startswith('http://'):
        result['control_elasticsearch_tls'] = 'FAIL'
        result['evidence_elasticsearch_tls'] = 'HTTP (unencrypted) URLs detected'
    else:
        result['control_elasticsearch_tls'] = 'UNKNOWN'
        result['evidence_elasticsearch_tls'] = 'URL protocol unclear'

    # 3) Cluster state restricted (CRITICAL/HIGH)
    if cluster_err.get('type') == 'security_exception':
        result['control_elasticsearch_cluster_state'] = 'PASS'
        result['evidence_elasticsearch_cluster_state'] = 'Cluster state blocked by security'
    elif cluster_resp:
        if any(k in cluster_resp for k in ('nodes', 'routing_table', 'metadata', 'routing_nodes', 'blocks')):
            result['control_elasticsearch_cluster_state'] = 'FAIL'
            result['evidence_elasticsearch_cluster_state'] = 'Cluster state accessible'
        else:
            result['control_elasticsearch_cluster_state'] = 'PASS'
            result['evidence_elasticsearch_cluster_state'] = 'Cluster state restricted'
    else:
        result['control_elasticsearch_cluster_state'] = 'UNKNOWN'
        result['evidence_elasticsearch_cluster_state'] = 'No cluster state response'

    # 4) Version hidden (MEDIUM)
    version_info = ''
    v = main_resp.get('version')
    if isinstance(v, dict):
        version_info = v.get('number', '') or ''
    if version_info:
        result['control_elasticsearch_version_hidden'] = 'FAIL'
        result['evidence_elasticsearch_version_hidden'] = f'Version exposed: {version_info}'
    else:
        result['control_elasticsearch_version_hidden'] = 'PASS'
        result['evidence_elasticsearch_version_hidden'] = 'Version information hidden'

    # 5) Default port (LOW)
    p = _port_to_int(norm.get('port'))
    if p in (9200, 9300):
        result['control_elasticsearch_default_port'] = 'FAIL'
        result['evidence_elasticsearch_default_port'] = f'Using default port {p}'
    elif p:
        result['control_elasticsearch_default_port'] = 'PASS'
        result['evidence_elasticsearch_default_port'] = f'Using non-default port {p}'
    else:
        result['control_elasticsearch_default_port'] = 'UNKNOWN'
        result['evidence_elasticsearch_default_port'] = 'Port information missing'

    # 6) Internal IP (LOW)
    nodes_obj = cluster_resp.get('nodes', {})
    nodes = _json_or_dict(nodes_obj)
    internal_ips = []
    roles_exposed = False

    if isinstance(nodes, dict):
        for _, node_info in nodes.items():
            node = _as_dict(node_info)
            # transport address can live under different shapes
            taddr = node.get('transport_address', '')
            if isinstance(taddr, dict):
                taddr = taddr.get('address', '') or ''
            if isinstance(taddr, str) and any(
                taddr.startswith(prefix) or f' {prefix}' in taddr or f'/{prefix}' in taddr
                for prefix in ('10.', '172.', '192.168.')
            ):
                internal_ips.append(taddr)

            roles = node.get('roles', [])
            if isinstance(roles, list) and roles:
                roles_exposed = True

    if internal_ips:
        result['control_elasticsearch_internal_ip'] = 'FAIL'
        result['evidence_elasticsearch_internal_ip'] = 'Internal IPs exposed: ' + ', '.join(internal_ips[:3])
    else:
        result['control_elasticsearch_internal_ip'] = 'PASS'
        result['evidence_elasticsearch_internal_ip'] = 'No internal IPs detected'

    # 7) Node roles (MEDIUM)
    if roles_exposed:
        result['control_elasticsearch_node_roles'] = 'FAIL'
        result['evidence_elasticsearch_node_roles'] = 'Node roles information exposed'
    else:
        result['control_elasticsearch_node_roles'] = 'PASS'
        result['evidence_elasticsearch_node_roles'] = 'Node roles hidden'

    return result
