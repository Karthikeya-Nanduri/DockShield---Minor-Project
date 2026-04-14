from colorama import init, Fore, Style

# -- Initialize colorama ------------------------------------------------
init(autoreset=True)

def print_terminal_summary(report):
    """
    Prints a clean, colored, human-readable summary
    of the report to the terminal.
    """

    # -- Step 1: Print the header ---------------------------------------
    print(f"\n{Style.BRIGHT}{'=' * 60}")
    print(f"  {report['tool']} v{report['version']} — Security Analysis Report")
    print(f"{'=' * 60}{Style.RESET_ALL}")

    # -- Step 2: Print file and timestamp info --------------------------
    print(f"  Timestamp     : {report['timestamp']}")
    print(f"  Total Issues  : {report['total_issues']}")
    
    print("  Files Analyzed:")
    for file_type, filepath in report['files_analyzed'].items():
        if filepath:
            print(f"    - {file_type.upper()}: {filepath}")

    # -- Step 3: Print overall severity with color ----------------------
    overall = report["overall_severity"]

    if overall == "CRITICAL":
        color = Fore.RED + Style.BRIGHT
    elif overall == "HIGH":
        color = Fore.RED
    elif overall == "MEDIUM":
        color = Fore.YELLOW
    elif overall == "LOW":
        color = Fore.CYAN
    else:
        color = Fore.GREEN

    print(f"\n  Overall Risk  : {color}{Style.BRIGHT}{overall}{Style.RESET_ALL}")
    print(f"  Risk Score    : {color}{Style.BRIGHT}{report['overall_risk_score']} / 10.0{Style.RESET_ALL}")
    print(f"{Style.BRIGHT}{'=' * 60}{Style.RESET_ALL}")

    # -- Step 4: Handle the SAFE case -----------------------------------
    if report["total_issues"] == 0:
        print(f"\n{Fore.GREEN}{Style.BRIGHT}  No issues found. Target Architecture is Secure!{Style.RESET_ALL}\n")
        return

    # -- Step 5: Print each finding grouped by file ----------------------
    print("\n  FINDINGS:")

    findings_by_file = report.get("findings_by_file", {})
    
    # Iterate explicitly across groups avoiding empty sections
    for section_label, group_key in [
        ("DOCKERFILE FINDINGS", "dockerfile"),
        ("COMPOSE FINDINGS", "compose"),
        ("ENV FILE FINDINGS", "envfile"),
        ("KUBERNETES FINDINGS", "kubernetes")
    ]:
        findings = findings_by_file.get(group_key, [])
        if not findings:
            continue
            
        print(f"\n  {Style.BRIGHT}-- {section_label} --{Style.RESET_ALL}\n")
        
        for index, finding in enumerate(findings, start=1):
            severity = finding["severity"]

            # Assign color per finding severity
            if severity == "CRITICAL":
                severity_color = Fore.RED + Style.BRIGHT
            elif severity == "HIGH":
                severity_color = Fore.RED
            elif severity == "MEDIUM":
                severity_color = Fore.YELLOW
            elif severity == "LOW":
                severity_color = Fore.CYAN
            else:
                severity_color = Fore.WHITE

            print(f"  [{index}] Rule       : {finding['rule']}")
            print(f"      Severity   : {severity_color}{severity} (Score: {finding.get('risk_score')}){Style.RESET_ALL}")
            
            # Print exact structural origins dynamically
            line = finding.get("line")
            resource = finding.get("resource_name")
            service = finding.get("service")
            
            if line is not None:
                print(f"      Line       : {line}")
            elif resource is not None:
                print(f"      Resource   : {resource} ({finding.get('resource_kind', 'Unknown')})")
            elif service is not None:
                print(f"      Service    : {service}")
            else:
                print(f"      Target     : Global / Implicit Configuration")
                
            # Stage Enrichment Display
            is_final_stage = finding.get("is_final_stage")
            if is_final_stage is not None:
                stage_status = "Final Image Stage" if is_final_stage else "Intermediate Builder Stage"
                print(f"      Stage      : {stage_status} ({finding.get('stage_name', 'Unknown')})")

            # Compliance Displays
            cis = finding.get("cis_benchmark")
            if isinstance(cis, dict):
                print(f"      CIS Standard: {cis.get('control_id')} (Level {cis.get('level')})")
            elif cis:
                print(f"      CIS Standard: {cis}")
                
            owasp = finding.get("owasp_category")
            if isinstance(owasp, dict):
                print(f"      OWASP Top 10: {owasp.get('code')} - {owasp.get('title')}")

            print(f"      Description: {finding['description']}")
            print(f"      Fix        : {Fore.GREEN}{finding['recommendation']}{Style.RESET_ALL}")
            print()

    # -- Step 6: Print the summary counts ------------------------------
    print(f"{Style.BRIGHT}{'=' * 60}{Style.RESET_ALL}")
    print(f"  {Style.BRIGHT}Summary:{Style.RESET_ALL}")
    print(f"  {Fore.RED}{Style.BRIGHT}CRITICAL : {report['summary'].get('CRITICAL', 0)}{Style.RESET_ALL}")
    print(f"  {Fore.RED}HIGH     : {report['summary'].get('HIGH', 0)}{Style.RESET_ALL}")
    print(f"  {Fore.YELLOW}MEDIUM   : {report['summary'].get('MEDIUM', 0)}{Style.RESET_ALL}")
    print(f"  {Fore.CYAN}LOW      : {report['summary'].get('LOW', 0)}{Style.RESET_ALL}")
    print(f"{Style.BRIGHT}{'=' * 60}{Style.RESET_ALL}")
    print()
