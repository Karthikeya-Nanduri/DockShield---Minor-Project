import json
from datetime import datetime

from compliance.cis_mapper import enrich_with_cis
from compliance.owasp_mapper import enrich_with_owasp
from compliance.risk_scorer import (
    score_findings, calculate_overall_score, score_to_label
)

def aggregate_all_findings(analysis_results):
    """
    Consolidates security findings across all parsed files (Dockerfile, Compose, Env, Kubernetes).
    Enriches them heavily with compliance standards (CIS, OWASP, CVSS-scaled Risk Scores).
    Produces the master JSON-ready data dictionary.
    """
    
    # 1. Collect all findings & tag with source type
    all_findings = []
    
    # Track discrete categorizations natively for the findings_by_file dict
    findings_by_file = {
        "dockerfile": [],
        "compose": [],
        "envfile": [],
        "kubernetes": []
    }
    
    for file_type in ["dockerfile", "compose", "envfile", "kubernetes"]:
        data = analysis_results.get(file_type, {})
        findings_list = data.get("findings", [])
        
        for f in findings_list:
            # Tag source file
            f["source_file_type"] = file_type
            
            # Map into localized categories
            findings_by_file[file_type].append(f)
            
            # Map into the master list
            all_findings.append(f)
            
    # 2. Enrich with rigid external compliance mapping algorithms
    all_findings = enrich_with_cis(all_findings)
    all_findings = enrich_with_owasp(all_findings)
    all_findings = score_findings(all_findings)
    
    # Sort the global array actively using the numerical risk_score generated backwards
    all_findings.sort(key=lambda x: x.get("risk_score", 0.0), reverse=True)
    
    # 3. Calculate Severity Threshold Metrics
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        sev = f.get("severity", "SAFE")
        if sev in counts:
            counts[sev] += 1
            
    # Priority severity extraction natively overrides
    overall_severity = "SAFE"
    priorities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    for p in priorities:
        if counts[p] > 0:
            overall_severity = p
            break
            
    # 4. Generate Master Weighted CVSS Risk Score
    overall_risk_score = calculate_overall_score(all_findings)
    
    # 5. Extract active filepath metadata safely 
    files_analyzed = {
        "dockerfile": analysis_results.get("dockerfile", {}).get("filepath"),
        "compose": analysis_results.get("compose", {}).get("filepath"),
        "envfile": analysis_results.get("envfile", {}).get("filepath"),
        "kubernetes": analysis_results.get("kubernetes", {}).get("filepath")
    }

    # 6. Build the rigid Final Master Report structure
    report = {
        "tool": "DockShield",
        "version": "2.0.0",
        "timestamp": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files_analyzed": files_analyzed,
        "total_issues": len(all_findings),
        "overall_severity": overall_severity,
        "overall_risk_score": overall_risk_score,
        "summary": counts,
        "compliance": {
            "cis_docker_benchmark": "Mapped",
            "cis_kubernetes_benchmark": "Mapped",
            "owasp_docker_top10": "Mapped"
        },
        "findings_by_file": findings_by_file,
        "all_findings": all_findings
    }
    
    return report

def aggregate_findings(dockerfile_path, findings):
    """
    Backwards compatibility wrapper to maintain functionality for standalone Dockerfile analysis instances.
    """
    analysis_results = {
        "dockerfile": {
            "filepath": dockerfile_path,
            "findings": findings
        },
        "compose": {
            "filepath": None, 
            "findings": []
        },
        "envfile": {
            "filepath": None, 
            "findings": []
        },
        "kubernetes": {
            "filepath": None, 
            "findings": []
        }
    }
    
    return aggregate_all_findings(analysis_results)
