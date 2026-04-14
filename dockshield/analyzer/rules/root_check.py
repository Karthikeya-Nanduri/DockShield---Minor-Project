import re

def check_root(parsed_lines):
    """
    Checks for root user usage in the Dockerfile.
    Detects both explicit root (USER root / USER 0)
    and implicit root (missing USER instruction entirely).
    Returns a list of findings.
    """

    findings = []

    # ── Step 1: Define the regex pattern ───────────────────────────────
    root_pattern = re.compile(r"^USER\s+(root|0)\s*$", re.IGNORECASE)

    # ── Step 2: Track whether any USER instruction exists ──────────────
    user_instruction_found = False

    # ── Step 3: Scan each parsed line ──────────────────────────────────
    for line_number, instruction, full_line in parsed_lines:

        # ── Step 4: Only process USER instruction lines ────────────────
        if instruction == "USER":
            user_instruction_found = True

            # ── Step 5: Check if it is explicitly root ─────────────────
            if root_pattern.match(full_line):
                findings.append({
                    "rule": "ROOT_USER",
                    "type": "explicit_root",
                    "line": line_number,
                    "description": (
                        f"Explicit root user detected at line {line_number}: '{full_line}'. "
                        "Running as root enables privilege escalation, "
                        "container escape and DoS attacks."
                    ),
                    "severity": "MEDIUM",
                    "recommendation": (
                        "Replace 'USER root' with a non-root user. "
                        "Example: RUN useradd -m appuser && USER appuser"
                    )
                })

    # ── Step 6: Check for missing USER instruction ─────────────────────
    if not user_instruction_found:
        findings.append({
            "rule": "ROOT_USER",
            "type": "implicit_root",
            "line": None,
            "description": (
                "No USER instruction found in the Dockerfile. "
                "Docker defaults to running as root when no USER is specified. "
                "This enables privilege escalation, container escape and DoS attacks."
            ),
            "severity": "MEDIUM",
            "recommendation": (
                "Add a non-root user to your Dockerfile. "
                "Example: RUN useradd -m appuser && USER appuser"
            )
        })

    return findings
