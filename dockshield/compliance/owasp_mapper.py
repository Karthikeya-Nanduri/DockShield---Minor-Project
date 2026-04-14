OWASP_DOCKER_TOP10 = {
    "D01": {
        "title": "Secure User Mapping",
        "description": "Ensure containers are run as explicitly isolated non-root users."
    },
    "D02": {
        "title": "Patch Management Strategy",
        "description": "Consistently update base images and application dependencies."
    },
    "D03": {
        "title": "Network Segmentation and Firewalling",
        "description": "Strictly isolate network traffic between containers to prevent unauthorized lateral movement."
    },
    "D04": {
        "title": "Secure Defaults and Hardening",
        "description": "Establish firm baselines using strict capability controls, seccomp, and AppArmor profiles."
    },
    "D05": {
        "title": "Maintain Security Contexts",
        "description": "Aggressively restrict extensive architectural bindings such as privileged mode and excessive volume mounts."
    },
    "D06": {
        "title": "Protect Secrets",
        "description": "Actively eliminate sensitive keys and credentials from entering static container images or configurations."
    },
    "D07": {
        "title": "Resource Protection",
        "description": "Formally enforce CPU and memory constraints limiting Denial of Service (DoS) vulnerability vectors."
    },
    "D08": {
        "title": "Container Image Integrity and Origin",
        "description": "Utilize verified foundational images and firmly block untrusted supply chain pathways."
    },
    "D09": {
        "title": "Follow Immutable Paradigm",
        "description": "Configurations and execution systems must remain static and read-only post compilation."
    },
    "D10": {
        "title": "Logging",
        "description": "Continuously audit comprehensive container activity layers."
    }
}

RULE_TO_OWASP = {
    "ROOT_USER": "D01",
    "HARDCODED_SECRET": "D06",
    "INSECURE_PORT": "D03",
    "RISKY_BASE_IMAGE": "D08",
    "SUPPLY_CHAIN_ATTACK": "D08",
    "SENSITIVE_FILE_COPY": "D06",
    "PRIVILEGED_CONTAINER": "D05",
    "DANGEROUS_VOLUME_MOUNT": "D05",
    "HOST_NETWORK_MODE": "D03",
    "MISSING_RESOURCE_LIMITS": "D07",
    "COMPOSE_HARDCODED_SECRET": "D06",
    "ENV_HARDCODED_SECRET": "D06",
    "ENV_HIGH_ENTROPY_VALUE": "D06",
    "K8S_ROOT_EXECUTION": "D01",
    "K8S_PRIVILEGED_CONTAINER": "D05",
    "K8S_HARDCODED_SECRET": "D06",
    "K8S_PRIVILEGE_ESCALATION": "D05",
    "K8S_MISSING_RESOURCE_LIMITS": "D07",
    "K8S_HOST_PID_SHARING": "D05",
    "K8S_HOST_IPC_SHARING": "D05",
    "K8S_HOST_NETWORK": "D03",
    "UNSAFE_PORT_BINDING": "D03"
}

def enrich_with_owasp(findings):
    """
    Enriches finding definitions with explicit OWASP Docker Top 10 categorical mappings structure.
    """
    for finding in findings:
        rule_name = finding.get("rule")
        owasp_code = RULE_TO_OWASP.get(rule_name)
        
        if owasp_code:
            category_details = OWASP_DOCKER_TOP10.get(owasp_code, {})
            finding["owasp_category"] = {
                "code": owasp_code,
                "title": category_details.get("title", "Unknown Category"),
                "description": category_details.get("description", "")
            }
            
    return findings
