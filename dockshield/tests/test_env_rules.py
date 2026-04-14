import sys
import os
import json

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyzer.envfile.env_parser import parse_env_file
from analyzer.envfile.env_rules import run_all_env_rules, calculate_shannon_entropy

filepath = "tests/test.env"

parsed = parse_env_file(filepath)
findings = run_all_env_rules(parsed)

with open("tests/env_test_results.txt", "w") as out:
    out.write(f"Total Findings: {len(findings)}\n")
    out.write(json.dumps(findings, indent=2))
    
    e1 = calculate_shannon_entropy("password")
    e2 = calculate_shannon_entropy("xK9mP2nQ7r")
    
    out.write(f"\n\nEntropy of 'password': {e1}\n")
    out.write(f"Entropy of 'xK9mP2nQ7r': {e2}\n")
