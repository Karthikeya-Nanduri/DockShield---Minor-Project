import sys
import os
import json
from collections import defaultdict

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyzer.kubernetes.k8s_parser import parse_k8s_manifest, extract_pod_specs
from analyzer.kubernetes.k8s_rules import run_all_k8s_rules

filepath = "tests/test_k8s.yaml"

docs = parse_k8s_manifest(filepath)
specs = extract_pod_specs(docs)
findings = run_all_k8s_rules(specs)

# Group findings by resource name
grouped = defaultdict(list)
for f in findings:
    grouped[f["resource_name"]].append(f)

with open("tests/k8s_test_results.txt", "w") as out:
    for name in ["root-pod", "priv-pod", "esc-pod", "secret-pod", "host-pod", "secure-pod"]:
        pod_findings = grouped.get(name, [])
        out.write(f"\n{'='*40}\n")
        out.write(f"Resource Name: {name}\n")
        out.write(f"Total Findings: {len(pod_findings)}\n")
        
        for p in pod_findings:
            out.write(f" -> [{p['severity']}] {p['rule']} ({p.get('type')})\n")
        
        out.write(json.dumps(pod_findings, indent=2))
        out.write("\n")
