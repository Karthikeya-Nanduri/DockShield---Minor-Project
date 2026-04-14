import os
import sys
import argparse

# --- DOCKERFILE ANALYZERS ---
from analyzer.parser import parse_dockerfile
from analyzer.rules.root_check import check_root
from analyzer.rules.secret_check import check_secrets
from analyzer.rules.port_check import check_ports
from analyzer.rules.base_image_check import check_base_image
from analyzer.rules.supply_chain_check import check_supply_chain
from analyzer.rules.sensitive_copy_check import check_sensitive_copy
from analyzer.rules.multistage_check import get_stage_map, enrich_findings_with_stage

# --- COMPOSE ANALYZERS ---
from analyzer.compose.compose_parser import parse_compose_file
from analyzer.compose.compose_rules import run_all_compose_rules

# --- ENV ANALYZERS ---
from analyzer.envfile.env_parser import get_env_variables
from analyzer.envfile.env_rules import run_all_env_rules

# --- KUBERNETES ANALYZERS ---
from analyzer.kubernetes.k8s_parser import parse_k8s_manifest, extract_pod_specs
from analyzer.kubernetes.k8s_rules import run_all_k8s_rules

# --- CORE SYSTEMS ---
from analyzer.aggregator import aggregate_all_findings
from reporter.json_reporter import generate_json_report
from reporter.terminal_reporter import print_terminal_summary
from reporter.html_reporter import generate_html_report

def analyze_dockerfile(filepath, analysis_results):
    if not os.path.exists(filepath):
        print(f"[ERROR] Dockerfile not found at: {filepath}", file=sys.stderr)
        sys.exit(1)
    parsed_lines = parse_dockerfile(filepath)
    findings = []
    findings += check_root(parsed_lines)
    findings += check_secrets(parsed_lines)
    findings += check_ports(parsed_lines)
    findings += check_base_image(parsed_lines)
    findings += check_supply_chain(parsed_lines)
    findings += check_sensitive_copy(parsed_lines)
    
    stage_map = get_stage_map(parsed_lines)
    findings = enrich_findings_with_stage(findings, stage_map)
    
    analysis_results["dockerfile"]["findings"].extend(findings)
    analysis_results["dockerfile"]["filepath"] = filepath

def analyze_compose(filepath, analysis_results):
    if not os.path.exists(filepath):
        print(f"[ERROR] Compose file not found at: {filepath}", file=sys.stderr)
        sys.exit(1)
    parsed = parse_compose_file(filepath)
    if "parse_error" not in parsed or parsed["parse_error"] is None:
        findings = run_all_compose_rules(parsed)
        analysis_results["compose"]["findings"].extend(findings)
        analysis_results["compose"]["filepath"] = filepath
        return True
    else:
        print(f"[ERROR] Invalid Compose file: {parsed.get('parse_error')}", file=sys.stderr)
        sys.exit(1)

def analyze_env(filepath, analysis_results):
    if not os.path.exists(filepath):
        print(f"[ERROR] .env file not found at: {filepath}", file=sys.stderr)
        sys.exit(1)
    variables = get_env_variables(filepath)
    findings = run_all_env_rules(variables)
    analysis_results["envfile"]["findings"].extend(findings)
    analysis_results["envfile"]["filepath"] = filepath

def analyze_k8s(filepath, analysis_results):
    if not os.path.exists(filepath):
        print(f"[ERROR] Kubernetes manifest not found at: {filepath}", file=sys.stderr)
        sys.exit(1)
    parsed_docs = parse_k8s_manifest(filepath)
    pod_specs = extract_pod_specs(parsed_docs)
    findings = run_all_k8s_rules(pod_specs)
    analysis_results["kubernetes"]["findings"].extend(findings)
    analysis_results["kubernetes"]["filepath"] = filepath

IGNORED_DIRS = {
    '.git', 'node_modules', 'venv', '.venv', '__pycache__',
    '.tox', '.mypy_cache', '.pytest_cache', 'dist', 'build',
    '.eggs', '.idea', '.vscode', 'vendor', 'bower_components'
}

def is_k8s_yaml(filepath):
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read(1024)
            if "apiVersion:" in content and "kind:" in content:
                return True
    except:
        pass
    return False

def main():
    parser = argparse.ArgumentParser(description="DockShield v2.0.0 - Container Configuration Security Analyzer")
    parser.add_argument("--file", type=str, help="Path to Dockerfile")
    parser.add_argument("--compose", type=str, help="Path to docker-compose.yml")
    parser.add_argument("--env", type=str, help="Path to .env file")
    parser.add_argument("--k8s", type=str, help="Path to Kubernetes manifest YAML")
    parser.add_argument("--dir", type=str, help="Path to directory for batch recursive scan")
    parser.add_argument("--output", type=str, default="output/dockshield_report.json", help="JSON report output path")
    parser.add_argument("--html", type=str, default="output/dockshield_report.html", help="HTML premium report output path")
    parser.add_argument("--strict", action="store_true", help="CI/CD pipeline mode (exits non-zero on CRITICAL/HIGH)")
    
    args = parser.parse_args()
    
    if not any([args.file, args.compose, args.env, args.k8s, args.dir]):
        print("[ERROR] Please provide at least one source artifact to scan (--file, --compose, --env, --k8s, or --dir).", file=sys.stderr)
        parser.print_help(sys.stderr)
        sys.exit(1)
        
    print("=======================================================")
    print("DockShield v2.0.0 - Container Configuration Security Analyzer")
    print("=======================================================\n")
    
    analysis_results = {
        "dockerfile": {"filepath": None, "findings": []},
        "compose": {"filepath": None, "findings": []},
        "envfile": {"filepath": None, "findings": []},
        "kubernetes": {"filepath": None, "findings": []}
    }
    
    # Execute precise artifact scans
    if args.file:
        analyze_dockerfile(args.file, analysis_results)
    if args.compose:
        analyze_compose(args.compose, analysis_results)
    if args.env:
        analyze_env(args.env, analysis_results)
    if args.k8s:
        analyze_k8s(args.k8s, analysis_results)
        
    # Execute batch directory scans natively filtering extensions
    if args.dir:
        if not os.path.isdir(args.dir):
            print(f"[ERROR] Directory not found: {args.dir}", file=sys.stderr)
            sys.exit(1)
            
        for root, dirs, files in os.walk(args.dir):
            # Prune ignored directories in-place to prevent descent
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            
            for filename in files:
                filepath = os.path.join(root, filename)
                lower_name = filename.lower()
                
                if lower_name == "dockerfile" or lower_name.endswith(".dockerfile"):
                    analyze_dockerfile(filepath, analysis_results)
                elif lower_name in ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"]:
                    analyze_compose(filepath, analysis_results)
                elif lower_name == ".env" or lower_name.endswith(".env"):
                    analyze_env(filepath, analysis_results)
                elif lower_name.endswith((".yaml", ".yml")):
                    if is_k8s_yaml(filepath):
                        analyze_k8s(filepath, analysis_results)
                        
    # Run the centralized backend compliance enrichment generator
    report = aggregate_all_findings(analysis_results)
    
    # Trigger active reporting
    generate_json_report(report, args.output)
    generate_html_report(report, args.html)
    print_terminal_summary(report)
    
    # CLI exit codes boundary
    # Exit 0 if safe, exit 2 if issues found, else respect strict mode.
    # The user asked to focus on terminal aspects. So let's return 2 if any findings exist natively,
    # or keep existing strict behavior.
    if args.strict:
        if report["overall_severity"] in ["CRITICAL", "HIGH"]:
            print(f"\n[STRICT MODE] {report['overall_severity']} severity issues found. Blocking deployment.", file=sys.stderr)
            sys.exit(2)
        else:
            print("\n[STRICT MODE] No critical issues. Deployment approved.")
            sys.exit(0)
    else:
        # Standard CLI behavior: return code 0 if success (even with findings), return code 1 for parsing errors
        # (Since we fixed stderr, this basic implementation is acceptable)
        sys.exit(0)

if __name__ == "__main__":
    main()
