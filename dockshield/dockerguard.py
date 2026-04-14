import argparse
import os
import sys
from analyzer.parser import parse_dockerfile
from analyzer.rules.root_check import check_root
from analyzer.rules.secret_check import check_secrets
from analyzer.aggregator import aggregate_findings
from reporter.json_reporter import generate_json_report
from reporter.terminal_reporter import print_terminal_summary


def main():
    # ── Step 1: Build the argument parser ──────────────────────────────
    parser = argparse.ArgumentParser(
        prog="dockshield",
        description="DockShield — A lightweight, proactive Dockerfile security analyzer.",
        epilog="Example: python3 dockshield.py --file ./Dockerfile"
    )

    # ── Step 2: Define the arguments ───────────────────────────────────
    parser.add_argument(
        "--file",
        required=True,
        help="Path to the Dockerfile you want to analyze."
    )

    parser.add_argument(
        "--output",
        required=False,
        default="output/dockshield_report.json",
        help="Path to save the JSON report. Default: output/dockshield_report.json"
    )

    # ── Step 3: Parse the arguments ────────────────────────────────────
    args = parser.parse_args()

    # ── Step 4: Validate the file ──────────────────────────────────────
    dockerfile_path = args.file

    if not os.path.exists(dockerfile_path):
        print(f"[ERROR] File not found: {dockerfile_path}")
        sys.exit(1)

    if not os.path.isfile(dockerfile_path):
        print(f"[ERROR] The path provided is not a file: {dockerfile_path}")
        sys.exit(1)

    # ── Step 5: Parse the Dockerfile ───────────────────────────────────
    print(f"\n[INFO] Analyzing: {dockerfile_path}\n")
    parsed_lines = parse_dockerfile(dockerfile_path)

    # ── Step 6: Run the rules ──────────────────────────────────────────
    findings = []
    findings += check_root(parsed_lines)
    findings += check_secrets(parsed_lines)

    # ── Step 7: Aggregate the findings ─────────────────────────────────
    report = aggregate_findings(dockerfile_path, findings)

    # ── Step 8: Generate the output ────────────────────────────────────
    generate_json_report(report, args.output)
    print_terminal_summary(report)


if __name__ == "__main__":
    main()
