from colorama import init, Fore, Style

# ── Initialize colorama ────────────────────────────────────────────────
init(autoreset=True)


def print_terminal_summary(report):
    """
    Prints a clean, colored, human-readable summary
    of the report to the terminal.
    """

    # ── Step 1: Print the header ───────────────────────────────────────
    print("=" * 60)
    print(f"  DockShield — Security Analysis Report")
    print("=" * 60)

    # ── Step 2: Print file and timestamp info ──────────────────────────
    print(f"  File Analyzed : {report['file_analyzed']}")
    print(f"  Timestamp     : {report['timestamp']}")
    print(f"  Total Issues  : {report['total_issues']}")

    # ── Step 3: Print overall severity with color ──────────────────────
    overall = report["overall_severity"]

    if overall == "HIGH":
        color = Fore.RED
    elif overall == "MEDIUM":
        color = Fore.YELLOW
    else:
        color = Fore.GREEN

    print(f"  Overall Risk  : {color}{Style.BRIGHT}{overall}{Style.RESET_ALL}")
    print("=" * 60)

    # ── Step 4: Handle the SAFE case ───────────────────────────────────
    if report["total_issues"] == 0:
        print(f"\n{Fore.GREEN}  No issues found. Your Dockerfile looks clean!\n")
        return

    # ── Step 5: Print each finding ─────────────────────────────────────
    print("\n  FINDINGS:\n")

    for index, finding in enumerate(report["findings"], start=1):

        severity = finding["severity"]

        # ── Step 6: Assign color per finding severity ──────────────────
        if severity == "HIGH":
            severity_color = Fore.RED
        elif severity == "MEDIUM":
            severity_color = Fore.YELLOW
        else:
            severity_color = Fore.WHITE

        # ── Step 7: Print finding details ─────────────────────────────
        print(f"  [{index}] Rule       : {finding['rule']}")
        print(f"      Severity   : {severity_color}{Style.BRIGHT}{severity}{Style.RESET_ALL}")

        # ── Step 8: Handle line number (None for implicit root) ────────
        line = finding.get("line")
        if line is not None:
            print(f"      Line       : {line}")
        else:
            print(f"      Line       : N/A (missing instruction)")

        print(f"      Description: {finding['description']}")
        print(f"      Fix        : {finding['recommendation']}")
        print()

    # ── Step 9: Print the summary counts ──────────────────────────────
    print("=" * 60)
    print(f"  Summary:")
    print(f"  {Fore.RED}HIGH   : {report['summary']['HIGH']}{Style.RESET_ALL}")
    print(f"  {Fore.YELLOW}MEDIUM : {report['summary']['MEDIUM']}{Style.RESET_ALL}")
    print("=" * 60)
    print()
