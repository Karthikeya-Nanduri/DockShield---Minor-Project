def parse_dockerfile(filepath):
    """
    Reads a Dockerfile line by line and returns a structured list.
    Each entry is a tuple: (line_number, instruction, full_line)
    Comments and blank lines are ignored.
    """

    parsed_lines = []

    # ── Step 1: Open and read the Dockerfile ───────────────────────────
    with open(filepath, "r") as f:
        lines = f.readlines()

    # ── Step 2: Process each line ──────────────────────────────────────
    for line_number, line in enumerate(lines, start=1):

        # ── Step 3: Clean the line ─────────────────────────────────────
        cleaned_line = line.strip()

        # ── Step 4: Skip blank lines ───────────────────────────────────
        if not cleaned_line:
            continue

        # ── Step 5: Skip comment lines ─────────────────────────────────
        if cleaned_line.startswith("#"):
            continue

        # ── Step 6: Extract the instruction keyword ────────────────────
        parts = cleaned_line.split()
        instruction = parts[0].upper()

        # ── Step 7: Store the structured result ────────────────────────
        parsed_lines.append((line_number, instruction, cleaned_line))

    return parsed_lines
