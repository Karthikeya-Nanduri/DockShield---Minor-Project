import statistics

# Baseline severity scoring index mapping loosely relative to CVSS constraints
SEVERITY_BASE_SCORES = {
    "CRITICAL": 9.5,
    "HIGH": 7.5,
    "MEDIUM": 5.0,
    "LOW": 2.5,
    "SAFE": 0.0
}

# Modifiers adjusting severity relative to direct exploitable exposure vs architectural mitigation
RULE_MULTIPLIERS = {
    "HARDCODED_SECRET": 1.22,         # CVSS ~9.2 (Critical Cloud Vector)
    "ENV_HARDCODED_SECRET": 1.22,     # Standard clear credential (Critical)
    "COMPOSE_HARDCODED_SECRET": 1.22, # Compose clear credential (Critical)
    "K8S_HARDCODED_SECRET": 1.22,     # K8s clear credential (Critical)
    "PRIVILEGED_CONTAINER": 1.0,      # Direct host access
    "DANGEROUS_VOLUME_MOUNT": 1.0,    # Direct host manipulation
    "K8S_HOST_PID_SHARING": 1.0,      # Process hijacking bypass
    "K8S_HOST_IPC_SHARING": 1.0,      # Subsystems hijack bypass
    "K8S_PRIVILEGED_CONTAINER": 1.0,  # Full host mapping bypass
    "HOST_NETWORK_MODE": 1.22,        # Network isolation completely bypassed (~9.2)
    "K8S_HOST_NETWORK": 1.22,         # Cluster boundary breached (~9.2)
    "ROOT_USER": 0.9,                 # Highly dangerous, slightly mitigated if isolation otherwise holds
    "SUPPLY_CHAIN_ATTACK": 0.9,       # Extremely dangerous, requires external trigger 
    "INSECURE_PORT": 0.85,            # Vulnerable surfaces
    "SENSITIVE_FILE_COPY": 0.85,      # Exposure vulnerability 
    "ENV_HIGH_ENTROPY_VALUE": 0.85,   # Highly likely exposed vulnerability
    "RISKY_BASE_IMAGE": 0.8,          # Architecturally flawed
    "MISSING_RESOURCE_LIMITS": 0.8,   # DoS vulnerabilities
    "K8S_ROOT_EXECUTION": 0.9,        # Root in K8s pod (mitigated by namespace isolation)
    "K8S_PRIVILEGE_ESCALATION": 0.9,  # Setuid/setgid bypass risk
    "K8S_MISSING_RESOURCE_LIMITS": 0.8, # K8s DoS vulnerability
    "UNSAFE_PORT_BINDING": 0.85       # Exposure on all interfaces
}

def score_finding(finding):
    """
    Computes a numerical risk score for a single finding based on base severity combined with rule-driven exploitability modifiers.
    """
    severity = finding.get("severity")
    rule = finding.get("rule")
    
    # Missing explicit severities automatically zero to SAFE to prevent uncalculated spikes.
    base_score = SEVERITY_BASE_SCORES.get(severity)
    if base_score is None:
        return 0.0
        
    # Default to 0.85 for any rule bypassing explicit mapping boundaries
    multiplier = RULE_MULTIPLIERS.get(rule, 0.85)
    
    score = base_score * multiplier
    
    # Cap statically at strict CVSS v3.1 absolute boundary
    return round(min(score, 10.0), 1)

def score_findings(findings):
    """
    Iterates across a findings sequence actively injecting the calculated risk_score field dynamically.
    """
    for finding in findings:
        finding["risk_score"] = score_finding(finding)
    return findings

def calculate_overall_score(findings):
    """
    Computes the master system score utilizing a custom CVSS-inspired weighting limit:
    60% heavily weighted to the absolute MAX vulnerability (worst-case), 40% weighted against the MEAN.
    """
    if not findings:
        return 0.0
        
    # Ensure findings all have risk_scores assigned securely
    scores = [f.get("risk_score", 0.0) for f in findings]
    
    if not scores:
        return 0.0
        
    max_score = max(scores)
    mean_score = statistics.mean(scores)
    
    # The algorithm factors massive vulnerability natively avoiding dilution amongst purely LOW variables.
    overall_score = (max_score * 0.6) + (mean_score * 0.4)
    
    return round(overall_score, 1)

def score_to_label(score):
    """
    Parses complex float metrics backwards into normalized severity string categories safely bound.
    """
    if score >= 9.0:
        return "CRITICAL" # 9.0 - 10.0
    elif score >= 7.0:
        return "HIGH"     # 7.0 - 8.9
    elif score >= 4.0:
        return "MEDIUM"   # 4.0 - 6.9
    elif score >= 0.1:
        return "LOW"      # 0.1 - 3.9
    else:
        return "SAFE"     # 0.0
