CIS_DOCKER_MAPPINGS = {
    "ROOT_USER": {
        "control_id": "CIS Docker Benchmark 4.1",
        "title": "Non-root container user",
        "level": 1,
        "description": "Ensure a user for the container has been created"
    },
    "HARDCODED_SECRET": {
        "control_id": "CIS Docker Benchmark 4.10",
        "title": "Secrets management",
        "level": 2,
        "description": "Do not store secrets in Dockerfiles"
    },
    "INSECURE_PORT": {
        "control_id": "CIS Docker Benchmark 5.8",
        "title": "Exposed ports",
        "level": 1,
        "description": "Ensure only needed ports are open on the container"
    },
    "RISKY_BASE_IMAGE": {
        "control_id": "CIS Docker Benchmark 4.2",
        "title": "Trusted base images",
        "level": 1,
        "description": "Use trusted base images for containers"
    },
    "SUPPLY_CHAIN_ATTACK": {
        "control_id": "CIS Docker Benchmark 4.3",
        "title": "Trusted registries",
        "level": 1,
        "description": "Do not install unnecessary packages in the container"
    },
    "SENSITIVE_FILE_COPY": {
        "control_id": "CIS Docker Benchmark 4.9",
        "title": "Sensitive files",
        "level": 2,
        "description": "Ensure secrets are not explicitly copied into the image"
    },
    "PRIVILEGED_CONTAINER": {
        "control_id": "CIS Docker Benchmark 5.4",
        "title": "Privileged mode",
        "level": 1,
        "description": "Restrict containers from acquiring additional privileges"
    },
    "DANGEROUS_VOLUME_MOUNT": {
        "control_id": "CIS Docker Benchmark 5.5",
        "title": "Volume mounts",
        "level": 1,
        "description": "Restrict unauthorized mount paths"
    },
    "HOST_NETWORK_MODE": {
        "control_id": "CIS Docker Benchmark 5.12",
        "title": "Host networking",
        "level": 2,
        "description": "Do not share the host's network namespace"
    },
    "MISSING_RESOURCE_LIMITS": {
        "control_id": "CIS Docker Benchmark 5.10",
        "title": "Resources",
        "level": 1,
        "description": "Ensure memory usage for containers is strictly limited"
    },
    "COMPOSE_HARDCODED_SECRET": {
        "control_id": "CIS Docker Benchmark 4.10",
        "title": "Secrets",
        "level": 2,
        "description": "Do not store secrets explicitly in compose"
    },
    "UNSAFE_PORT_BINDING": {
        "control_id": "CIS Docker Benchmark 5.7",
        "title": "Port binding",
        "level": 1,
        "description": "Ensure privileged ports are restricted"
    },
    "ENV_HARDCODED_SECRET": {
        "control_id": "CIS Docker Benchmark 4.10",
        "title": "Secrets",
        "level": 2,
        "description": "Do not store secrets in environment files"
    },
    "ENV_HIGH_ENTROPY_VALUE": {
        "control_id": "CIS Docker Benchmark 4.10",
        "title": "Secrets",
        "level": 2,
        "description": "Do not store secrets in environment files"
    }
}

CIS_K8S_MAPPINGS = {
    "K8S_ROOT_EXECUTION": {
        "control_id": "CIS Kubernetes Benchmark 5.2.6",
        "title": "Minimize the admission of root containers",
        "level": 1,
        "description": "Ensure containers securely run as an unprivileged user"
    },
    "K8S_PRIVILEGED_CONTAINER": {
        "control_id": "CIS Kubernetes Benchmark 5.2.1",
        "title": "Minimize the admission of privileged containers",
        "level": 1,
        "description": "Ensure privileged containers are blocked"
    },
    "K8S_PRIVILEGE_ESCALATION": {
        "control_id": "CIS Kubernetes Benchmark 5.2.5",
        "title": "Minimize the admission of containers with privilege escalation",
        "level": 1,
        "description": "Ensure containers cannot escalate privileges"
    },
    "K8S_HARDCODED_SECRET": {
        "control_id": "CIS Kubernetes Benchmark 5.4.1",
        "title": "Prefer using secrets as files over secrets as environment variables",
        "level": 1,
        "description": "Securely bind secrets through volume mappings"
    },
    "K8S_MISSING_RESOURCE_LIMITS": {
        "control_id": "CIS Kubernetes Benchmark 5.2.4",
        "title": "Minimize the admission of containers not defining resource constraints",
        "level": 1,
        "description": "Ensure limits are formally constrained"
    },
    "K8S_HOST_PID_SHARING": {
        "control_id": "CIS Kubernetes Benchmark 5.2.2",
        "title": "Minimize the admission of containers wishing to share the host process ID namespace",
        "level": 1,
        "description": "Ensure host PID is strictly barred"
    },
    "K8S_HOST_IPC_SHARING": {
        "control_id": "CIS Kubernetes Benchmark 5.2.3",
        "title": "Minimize the admission of containers wishing to share the host IPC namespace",
        "level": 1,
        "description": "Ensure host IPC is strictly barred"
    },
    "K8S_HOST_NETWORK": {
        "control_id": "CIS Kubernetes Benchmark 5.2.4",
        "title": "Minimize the admission of containers wishing to share the host network namespace",
        "level": 1,
        "description": "Ensure host networking is restricted"
    }
}

def enrich_with_cis(findings):
    """
    Upgrades the existing 'cis_benchmark' string mapping inside findings to full CIS reference dictionaries.
    """
    for finding in findings:
        rule_name = finding.get("rule")
        
        # Pull matching data across both configuration mappings
        mapped_dict = CIS_DOCKER_MAPPINGS.get(rule_name) or CIS_K8S_MAPPINGS.get(rule_name)
        
        if mapped_dict:
            finding["cis_benchmark"] = mapped_dict
            
    return findings
