from datetime import datetime


def aggregate_findings(dockerfile_path, findings):
    """
    Takes all raw findings from both rules,
    counts them by severity, calculates overall
    risk level, and returns a structured report dictionary.
    """

    # ── Step 1: Initialize severity counters ───────────────────────────
    severity_counts = {
        "HIGH": 0,
        "MEDIUM": 0
    }

    # ── Step 2: Count findings by severity ─────────────────────────────
    for finding in findings:
        severity = finding.get("severity")
        if severity in severity_counts:
            severity_counts[severity] += 1

    # ── Step 3: Calculate overall severity ─────────────────────────────
    if severity_counts["HIGH"] > 0:
        overall_severity = "HIGH"
    elif severity_counts["MEDIUM"] > 0:
        overall_severity = "MEDIUM"
    else:
        overall_severity = "SAFE"

    # ── Step 4: Build the final report dictionary ──────────────────────
    report = {
        "tool": "DockShield",
        "version": "1.0.0",
        "file_analyzed": dockerfile_path,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_issues": len(findings),
        "overall_severity": overall_severity,
        "summary": {
            "HIGH": severity_counts["HIGH"],
            "MEDIUM": severity_counts["MEDIUM"]
        },
        "findings": findings
    }

    return report
