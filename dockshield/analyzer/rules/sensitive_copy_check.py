import re

SENSITIVE_FILE_PATTERNS = [
    r"\.ssh", r"id_rsa", r"id_dsa", r"id_ecdsa", r"id_ed25519",
    r"\.env\b", r"\.env\.",
    r"\.pem", r"\.key", r"\.p12", r"\.pfx",
    r"credentials", r"\.aws/credentials",
    r"\.bash_history", r"\.zsh_history",
    r"shadow", r"passwd"
]

# Pre-compile the regex patterns for efficiency
COMPILED_PATTERNS = [re.compile(p, re.IGNORECASE) for p in SENSITIVE_FILE_PATTERNS]

HTTP_PATTERN = re.compile(r"https?://", re.IGNORECASE)

def check_sensitive_copy(parsed_lines):
    """
    Checks for sensitive files being copied into the image via COPY or ADD.
    """
    findings = []
    
    # ── Step 1: Scan each parsed line ──────────────────────────────────
    for line_number, instruction, full_line in parsed_lines:
        
        # ── Step 2: Only process COPY and ADD ──────────────────────────
        if instruction in ("COPY", "ADD"):
            
            # Step 2a: Skip ADD instructions with URLs (Supply Chain Check handles this)
            if instruction == "ADD" and HTTP_PATTERN.search(full_line):
                continue
                
            # ── Step 3: Check against sensitive patterns ───────────────
            for pattern_obj, raw_pattern in zip(COMPILED_PATTERNS, SENSITIVE_FILE_PATTERNS):
                if pattern_obj.search(full_line):
                    findings.append({
                        "rule": "SENSITIVE_FILE_COPY",
                        "type": "sensitive_file_in_image",
                        "line": line_number,
                        "matched_pattern": raw_pattern,
                        "instruction": instruction,
                        "description": f"Instruction '{instruction}' is copying a potentially sensitive file (matched pattern: {raw_pattern}).",
                        "severity": "HIGH",
                        "recommendation": "Never bake sensitive files or credentials into the docker image. Utilize Docker secrets, volume mounts, or runtime environment variables instead.",
                        "cis_benchmark": "CIS Docker Benchmark 4.9",
                        "owasp": "Docker Top 10 D09"
                    })
                    # Break loop to avoid duplicate findings for the same line
                    break
                    
    return findings
