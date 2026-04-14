import sys
import os
import json

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyzer.compose.compose_parser import parse_compose_file
from analyzer.compose.compose_rules import run_all_compose_rules

yamls = {
    "test_privileged": """
version: "3"
services:
  web:
    image: nginx
    privileged: true
""",
    "test_sock": """
version: "3"
services:
  web:
    image: nginx
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
""",
    "test_host_net": """
version: "3"
services:
  web:
    image: nginx
    network_mode: "host"
""",
    "test_no_limit": """
version: "3"
services:
  web:
    image: nginx
    # no deploy block
""",
    "test_secret": """
version: "3"
services:
  web:
    image: nginx
    environment:
      API_KEY: "secret123"
""",
    "test_port": """
version: "3"
services:
  web:
    image: nginx
    ports:
      - "0.0.0.0:3306:3306"
""",
    "test_clean": """
version: "3"
services:
  web:
    image: nginx
    network_mode: "bridge"
    ports:
      - "127.0.0.1:80:80"
    deploy:
      resources:
        limits:
          cpus: "0.5"
          memory: "512M"
"""
}

with open("tests/compose_test_results.txt", "w") as out:
    for name, content in yamls.items():
        filepath = f"tests/{name}.yml"
        with open(filepath, "w") as f:
            f.write(content.strip())
            
        parsed = parse_compose_file(filepath)
        findings = run_all_compose_rules(parsed)
        
        # We only care about the specific finding for this exact test case in the logs 
        # (Actually `test_no_limit` finding will trigger on EVERY test case above except test_clean because none of them define limits! 
        # So we filter for the finding we specifically want or just print them all)
        
        out.write(f"\n--- {name} Total Issues: {len(findings)} ---\n")
        out.write(json.dumps(findings, indent=2))
        out.write("\n")
