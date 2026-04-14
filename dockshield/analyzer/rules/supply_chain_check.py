import re

PIPE_TO_SHELL_PATTERN = re.compile(r"(?:curl|wget)[^|]*\|.*?(?:bash|sh|zsh)\b", re.IGNORECASE)
REMOTE_ADD_PATTERN = re.compile(r"^ADD\b.*?https?://", re.IGNORECASE)

def check_supply_chain(parsed_lines):
    """
    Checks for supply chain attack vectors:
    - Piping curl/wget directly to a shell (unverified remote execution)
    - Using ADD to download remote files
    """
    findings = []
    
    # ── Step 1: Scan each parsed line ──────────────────────────────────
    for line_number, instruction, full_line in parsed_lines:
        
        # ── Step 2: Handle RUN instructions ────────────────────────────
        if instruction == "RUN":
            if PIPE_TO_SHELL_PATTERN.search(full_line):
                findings.append({
                    "rule": "SUPPLY_CHAIN_ATTACK",
                    "type": "curl_pipe_shell",
                    "line": line_number,
                    "description": "Script downloaded via curl/wget and piped directly to a shell. This executes remote code without any verification.",
                    "severity": "HIGH",
                    "recommendation": "Download the script first using curl/wget, verify its SHA256 checksum locally, and then execute it.",
                    "cis_benchmark": "CIS Docker Benchmark 4.3",
                    "owasp": "Docker Top 10 D06"
                })
                
        # ── Step 3: Handle ADD instructions ────────────────────────────
        elif instruction == "ADD":
            if REMOTE_ADD_PATTERN.search(full_line):
                findings.append({
                    "rule": "SUPPLY_CHAIN_ATTACK",
                    "type": "remote_add",
                    "line": line_number,
                    "description": "ADD instruction is used to fetch a remote package. This compromises supply chain security and bloats the image.",
                    "severity": "HIGH",
                    "recommendation": "Use RUN with curl/wget, verify the checksum, unpack it, and cleanup the archive in the exact same layer.",
                    "cis_benchmark": "CIS Docker Benchmark 4.3",
                    "owasp": "Docker Top 10 D06"
                })
                
    return findings
