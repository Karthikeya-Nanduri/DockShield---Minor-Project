import json
import os


def generate_json_report(report, output_path):
    """
    Takes the final report dictionary and saves
    it as a formatted JSON file at the output path.
    """

    # ── Step 1: Ensure the output directory exists ─────────────────────
    output_dir = os.path.dirname(output_path)
    if output_dir and not os.path.exists(output_dir):
        os.makedirs(output_dir)

    # ── Step 2: Write the report to a JSON file ────────────────────────
    with open(output_path, "w") as f:
        json.dump(report, f, indent=4)

    # ── Step 3: Confirm the file was saved ─────────────────────────────
    print(f"[INFO] JSON report saved to: {output_path}\n")
