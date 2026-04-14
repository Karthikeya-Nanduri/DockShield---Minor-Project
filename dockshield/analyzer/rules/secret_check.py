import re

# ── Step 1: Define the sensitive keywords list ─────────────────────────
SENSITIVE_KEYWORDS = [
    "PASSWORD", "PASSWD", "SECRET", "API_KEY", "TOKEN",
    "AUTH", "PRIVATE_KEY", "ACCESS_KEY", "DB_PASS",
    "DATABASE_PASSWORD", "AWS_SECRET", "CREDENTIALS",
    "DB_PASSWORD", "APP_SECRET", "CLIENT_SECRET",
    "ENCRYPTION_KEY", "JWT_SECRET", "MASTER_KEY"
]


def check_secrets(parsed_lines):
    """
    Checks for hardcoded sensitive keywords in ENV and ARG instructions.
    Only flags when a value is actually assigned (KEY=value).
    Returns a list of findings.
    """

    findings = []

    # ── Step 2: Build the regex pattern dynamically ────────────────────
    keywords_pattern = "|".join(SENSITIVE_KEYWORDS)
    secret_pattern = re.compile(
        rf"^(ENV|ARG)\s+.*?({keywords_pattern})\s*=\s*.+",
        re.IGNORECASE
    )

    # ── Step 3: Build keyword extractor pattern ────────────────────────
    keyword_finder = re.compile(
        rf"({keywords_pattern})",
        re.IGNORECASE
    )

    # ── Step 4: Scan each parsed line ──────────────────────────────────
    for line_number, instruction, full_line in parsed_lines:

        # ── Step 5: Only process ENV and ARG lines ─────────────────────
        if instruction not in ("ENV", "ARG"):
            continue

        # ── Step 6: Match against the secret pattern ───────────────────
        if secret_pattern.match(full_line):

            # ── Step 7: Find which keyword triggered the match ─────────
            keyword_match = keyword_finder.search(full_line)
            matched_keyword = keyword_match.group(1).upper() if keyword_match else "UNKNOWN"

            # ── Step 8: Append the finding ─────────────────────────────
            findings.append({
                "rule": "HARDCODED_SECRET",
                "type": f"{instruction.lower()}_secret",
                "line": line_number,
                "matched_keyword": matched_keyword,
                "instruction": instruction,
                "description": (
                    f"Hardcoded secret detected at line {line_number}: '{full_line}'. "
                    f"The keyword '{matched_keyword}' suggests sensitive data is "
                    "embedded directly in the Dockerfile. "
                    "This exposes credentials in image layers and version control."
                ),
                "severity": "HIGH",
                "recommendation": (
                    f"Remove the hardcoded value from '{instruction} {matched_keyword}=...'. "
                    "Use Docker secrets or environment variable injection at runtime instead. "
                    "Example: Pass secrets using --env-file or Docker Swarm secrets."
                )
            })

    return findings
