#!/usr/bin/env python3
"""
Database Risk Atlas - Streaming Runner
Streams exposed databases from Netlas and analyzes security risks.
"""

import argparse
import json
import sys
from pathlib import Path
from processor import process_netlas_to_csv   

def main():
    parser = argparse.ArgumentParser(
        description="Stream exposed databases from Netlas and analyze risks"
    )
    parser.add_argument("--query", required=True,
                        help="Netlas query (e.g., 'protocol:mongodb')")
    parser.add_argument("--size", type=int, default=1000,
                        help="Batch size for streaming (default: 1000)")
    parser.add_argument("--out", required=True,
                        help="Output directory path")
    parser.add_argument("--token", required=True,
                        help="Netlas API token")
    parser.add_argument("--all", action="store_true",
                        help="Download all results (stream until exhausted)")

    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Output files
    csv_output = out_dir / f"processed_stream_{args.size}.csv"
    summary_json = out_dir / f"summary_stream_{args.size}.json"

    try:
        print(f"Streaming with batch size {args.size} for query:\n{args.query}")

        process_netlas_to_csv(
            query=args.query,
            csv_path=str(csv_output),
            summary_json_path=str(summary_json),
            size=args.size,
            use_all=args.all,
            api_key=args.token
        )

        print("\n" + "=" * 60)
        print("STREAMING ANALYSIS COMPLETE")
        print("=" * 60)

        # Print summary
        with open(summary_json) as f:
            summary = json.load(f)

        print(f"Total instances analyzed: {summary['total']}")
        print(f"Query: {summary.get('query', 'N/A')}")
        print(f"Batch size: {summary.get('batch_size', 'N/A')}")

        if 'services' in summary and summary['services']:
            print("\nServices found:")
            for service, count in summary['services'].items():
                print(f"  {service}: {count}")

        print("\nRisk distribution:")
        print(f"  CRITICAL: {summary.get('critical_risk', 0)} ({summary.get('critical_risk_pct', 0)}%)")
        print(f"  HIGH:     {summary.get('high_risk', 0)} ({summary.get('high_risk_pct', 0)}%)")
        print(f"  MEDIUM:   {summary.get('medium_risk', 0)} ({summary.get('medium_risk_pct', 0)}%)")
        print(f"  LOW:      {summary.get('low_risk', 0)} ({summary.get('low_risk_pct', 0)}%)")

        if 'fail_count_stats' in summary:
            stats = summary['fail_count_stats']
            print("\nFailure statistics:")
            print(f"  Min failures per record: {stats.get('min', 0)}")
            print(f"  Max failures per record: {stats.get('max', 0)}")
            print(f"  Avg failures per record: {stats.get('mean', 0)}")

        print("\nFiles generated:")
        print(f"  Processed CSV:  {csv_output}")
        print(f"  Summary JSON:   {summary_json}")

    except KeyboardInterrupt:
        print("\n⚠️  Streaming interrupted by user")
        print("Partial results may be available in output files")
        sys.exit(1)
    except Exception as e:
        print(f"❌ Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
