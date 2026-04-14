import sys
from pprint import pprint

# Adjust path so we can import modules
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyzer.compose.compose_parser import parse_compose_file, get_service_names

files = [
    "tests/compose_valid.yml", 
    "tests/compose_invalid.yml", 
    "tests/compose_no_services.yml"
]

with open("tests/results.txt", "w") as out:
    for f in files:
        out.write(f"\n{'='*40}\n")
        out.write(f"Testing {f}\n")
        res = parse_compose_file(f)
        out.write(f"Parse Error    : {res.get('parse_error') is not None}\n")
        if res.get('parse_error'):
            out.write(f"Error Message  : {res.get('parse_error').splitlines()[0]}\n")
        out.write(f"Services Found : {len(res.get('services', {}))}\n")
        out.write(f"Service Names  : {get_service_names(res)}\n")
        out.write(f"{'='*40}\n")
