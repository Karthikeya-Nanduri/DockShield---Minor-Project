EOL_IMAGES = [
    "ubuntu:14.04", "ubuntu:16.04", "python:2.7", "python:2",
    "node:6", "node:8", "node:10", "debian:jessie", 
    "debian:stretch", "centos:6", "centos:7", "ruby:2.3",
    "ruby:2.4", "php:5", "php:7.0", "php:7.1"
]

RISKY_TAGS = ["latest", "LATEST", "Latest"]

def check_base_image(parsed_lines):
    """
    Checks for risky base image usage (EOL versions or "latest" tags).
    Returns a list of findings.
    """
    findings = []
    
    # ── Step 1: Scan each parsed line ──────────────────────────────────
    for line_number, instruction, full_line in parsed_lines:
        
        # ── Step 2: Only process FROM instruction lines ────────────────
        if instruction == "FROM":
            tokens = full_line.split()
            image_token = None
            
            # Extract just the image:tag part, skipping 'FROM' and flags like '--platform=...'
            for token in tokens[1:]:
                if token.startswith("--"):
                    continue
                image_token = token
                break
                
            if not image_token:
                continue
                
            # Skip valid minimal base 'scratch'
            if image_token.lower() == "scratch":
                continue
                
            # ── Step 3: Check if the image uses a risky tag (latest) ───
            has_risky_tag = False
            
            # If no colon or digest, 'latest' is implicitly used by Docker
            if ":" not in image_token and "@" not in image_token:
                has_risky_tag = True
            else:
                # Check for explicit risky tags like 'latest'
                for risky_tag in RISKY_TAGS:
                    # Match exact tag after colon (handles digests too if formatted weirdly)
                    if f":{risky_tag}" in image_token:
                        has_risky_tag = True
                        break
                        
            if has_risky_tag:
                findings.append({
                    "rule": "RISKY_BASE_IMAGE",
                    "type": "latest_tag",
                    "line": line_number,
                    "image": image_token,
                    "description": f"Base image '{image_token}' relies on the 'latest' tag. This makes builds irreproducible and prone to unexpected vulnerabilities.",
                    "severity": "MEDIUM",
                    "recommendation": "Pin the base image to a specific version tag or a SHA256 digest.",
                    "cis_benchmark": "CIS Docker Benchmark 4.2",
                    "owasp": "Docker Top 10 D06"
                })

            # ── Step 4: Check if the image matches an EOL image ────────
            # We strip any alias (AS builder) before it reaches this point naturally
            if image_token in EOL_IMAGES:
                findings.append({
                    "rule": "RISKY_BASE_IMAGE",
                    "type": "end_of_life_image",
                    "line": line_number,
                    "image": image_token,
                    "description": f"Base image '{image_token}' is End-of-Life (EOL) and no longer receives security updates.",
                    "severity": "HIGH",
                    "recommendation": "Upgrade to an actively maintained base image version.",
                    "cis_benchmark": "CIS Docker Benchmark 4.2",
                    "owasp": "Docker Top 10 D06"
                })
                
    return findings
