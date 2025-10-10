"""
MongoDB Security Controls
Based on CIS MongoDB Benchmark and NIST guidelines
"""

from typing import Dict, Any
import re

CONTROL_KEYS = [
    'mongodb_auth',
    'mongodb_version',
    'mongodb_build_info',
    'mongodb_default_port',
    'mongodb_admin_db'
]


def evaluate(norm: Dict[str, Any]) -> Dict[str, Any]:
    """
    Evaluate MongoDB security controls.
    
    Args:
        norm: Normalized database record
        
    Returns:
        Dictionary with control_* and evidence_* keys
    """
    raw = norm.get('_raw', {})
    mongodb_data = raw.get('mongodb', {})
    
    result = {}
    
    # 1. Authentication Required (CRITICAL)

    is_master = mongodb_data.get('is_master', {})
    build_info = mongodb_data.get('build_info', {})
    
    if isinstance(is_master, dict) and is_master:
        result['control_mongodb_auth'] = 'FAIL'
        result['evidence_mongodb_auth'] = 'is_master data accessible without authentication'
    elif isinstance(build_info, dict) and build_info:
        result['control_mongodb_auth'] = 'FAIL' 
        result['evidence_mongodb_auth'] = 'build_info accessible without authentication'
    else:
        result['control_mongodb_auth'] = 'PASS'
        result['evidence_mongodb_auth'] = 'No is_master or build_info data returned'
    
    # 2. Version Hidden (MEDIUM)
    
    version = ''
    if isinstance(build_info, dict):
        version = build_info.get('version', '')
    
    if version and version not in ['', 'None', 'null']:
        result['control_mongodb_version'] = 'FAIL'
        result['evidence_mongodb_version'] = f'Version exposed: {version}'
    else:
        result['control_mongodb_version'] = 'PASS'
        result['evidence_mongodb_version'] = 'Version information hidden'
    
    # 3. Build Info Hidden (MEDIUM)  
    
    if isinstance(build_info, dict) and build_info:
        # Check for identifying build information
        identifying_fields = ['git_version', 'gitVersion', 'sys_info', 
                            'build_environment', 'allocator']
        exposed_fields = [f for f in identifying_fields if build_info.get(f)]
        
        if exposed_fields:
            result['control_mongodb_build_info'] = 'FAIL'
            result['evidence_mongodb_build_info'] = f'Build info exposed: {", ".join(exposed_fields)}'
        else:
            result['control_mongodb_build_info'] = 'PASS'
            result['evidence_mongodb_build_info'] = 'Build info minimal or hidden'
    else:
        result['control_mongodb_build_info'] = 'PASS'
        result['evidence_mongodb_build_info'] = 'No build info accessible'
    
    # 4. Default Port Not Exposed (LOW)
    port = norm.get('port')
    if port == 27017:
        result['control_mongodb_default_port'] = 'FAIL'
        result['evidence_mongodb_default_port'] = 'Using default port 27017'
    elif port:
        result['control_mongodb_default_port'] = 'PASS'
        result['evidence_mongodb_default_port'] = f'Using non-default port {port}'
    else:
        result['control_mongodb_default_port'] = 'UNKNOWN'
        result['evidence_mongodb_default_port'] = 'Port information missing'
    
    # 5. Admin/System Database Restricted (CRITICAL)
    databases = mongodb_data.get('databases', {})
    if isinstance(databases, dict) and databases:
        
        db_names = list(databases.keys()) if databases else []
        admin_dbs = [db for db in db_names if 'admin' in db.lower() or 
                    db in ['config', 'local']]
        
        if admin_dbs:
            result['control_mongodb_admin_db'] = 'FAIL'
            result['evidence_mongodb_admin_db'] = f'Admin databases exposed: {", ".join(admin_dbs)}'
        else:
            result['control_mongodb_admin_db'] = 'FAIL'
            result['evidence_mongodb_admin_db'] = 'Database listing accessible'
    else:
        result['control_mongodb_admin_db'] = 'PASS'
        result['evidence_mongodb_admin_db'] = 'Database listing not accessible'
    
    return result
