# Netlas Studies

A production-ready tool for analyzing exposed database instances found via Netlas for security misconfigurations. Supports MongoDB, Elasticsearch, MySQL, MSSQL, Oracle, and PostgreSQL.

## Features

- **Comprehensive Security Controls**: Implements 37+ security controls across 6 database types
- **Hierarchical Risk Labeling**: Deterministic risk classification (HIGH/MEDIUM/LOW) based on control severity
- **Netlas Integration**: Direct integration with Netlas Download API
- **Production Ready**: Modular architecture, detailed documentation

## Quick Start

### Installation

```bash
git clone <repository>
cd Netlas-studies
pip install -r requirements.txt
```

### Usage

```bash
python3 stream_runner.py \    
  --query protocol:"postgres" \
  --size 500 \
  --token gBfDBjHZs2TGGBtLmIoW0HPeqYIsBehq \
  --out ./results
```

### Example Output

```
Streaming with batch size 500 for query:
protocol:postgres
Streaming records from Netlas (no filtering)...
Parsing & Controls: 500lines [00:02, 175.35lines/s]
Parsed 500 rows (kept everything except malformed JSON).
Risk Labeling: 100%|###########################################| 500/500 [00:00<00:00, 22570.41rows/s]
Saved processed data: results/processed_stream_500.csv

Risk Distribution:
CRITICAL: 0 (0.0%)
HIGH:     101 (20.2%)
MEDIUM:   399 (79.8%)
LOW:      0 (0.0%)

Failure Statistics:
Min failures: 3
Max failures: 5
Avg failures: 4.18

============================================================
STREAMING ANALYSIS COMPLETE
============================================================
Total instances analyzed: 500
Query: protocol:postgres
Batch size: 500

Services found:
  postgres: 500

Risk distribution:
  CRITICAL: 0 (0.0%)
  HIGH:     101 (20.2%)
  MEDIUM:   399 (79.8%)
  LOW:      0 (0.0%)

Failure statistics:
  Min failures per record: 3
  Max failures per record: 5
  Avg failures per record: 4.18

Files generated:
  Processed CSV:  results/processed_stream_500.csv
  Summary JSON:   results/summary_stream_500.json
```

## Architecture

```
database-risk-atlas/
├── stream_runner.py                 
├── processor.py             
├── controls/                
│   ├── mongodb.py
│   ├── elasticsearch.py
│   ├── mysql.py
│   ├── mssql.py
│   ├── oracle.py
│   └── postgres.py                 
├── requirements.txt
└── README.md
```

## Ethical Use

This tool is designed for **defensive security research only**:

- ✅ Analyze publicly accessible database instances
- ✅ Identify security misconfigurations  
- ✅ Generate risk assessments for remediation
- ❌ Do NOT attempt to access database contents
- ❌ Do NOT perform authentication attacks
- ❌ Do NOT access sensitive data

The tool only processes metadata already collected by Netlas scans and does not perform any active probing.

## References

- [CIS MongoDB Benchmark](https://www.cisecurity.org/benchmark/mongodb)
- [CIS MySQL Benchmark](https://www.cisecurity.org/benchmark/mysql)  
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [Elasticsearch Security](https://www.elastic.co/guide/en/elasticsearch/reference/current/security-settings.html)