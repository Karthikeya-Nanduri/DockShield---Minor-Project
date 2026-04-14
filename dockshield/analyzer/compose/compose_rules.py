import re

try:
    from analyzer.rules.secret_check import SENSITIVE_KEYWORDS
except ImportError:
    # Fallback identical list if import fails
    SENSITIVE_KEYWORDS = [
        "PASSWORD", "PASSWD", "SECRET", "API_KEY", "TOKEN",
        "AUTH", "PRIVATE_KEY", "ACCESS_KEY", "DB_PASS",
        "DATABASE_PASSWORD", "AWS_SECRET", "CREDENTIALS",
        "DB_PASSWORD", "APP_SECRET", "CLIENT_SECRET",
        "ENCRYPTION_KEY", "JWT_SECRET", "MASTER_KEY"
    ]

def check_privileged_mode(parsed_compose):
    findings = []
    services = parsed_compose.get("services", {})
    if not isinstance(services, dict): return findings
    
    for svc_name, config in services.items():
        if isinstance(config, dict) and config.get("privileged") is True:
            findings.append({
                "rule": "PRIVILEGED_CONTAINER",
                "type": "privileged_mode_enabled",
                "line": None,
                "service": svc_name,
                "description": "Container runs in privileged mode, granting it full capabilities and host access. This is a severe security risk.",
                "severity": "CRITICAL",
                "recommendation": "Remove 'privileged: true'. Specify exactly which capabilities the container requires using 'cap_add' instead.",
                "cis_benchmark": "CIS Docker Benchmark 5.4",
                "owasp": "Docker Top 10 D04"
            })
    return findings

def check_dangerous_volumes(parsed_compose):
    findings = []
    services = parsed_compose.get("services", {})
    if not isinstance(services, dict): return findings
    
    for svc_name, config in services.items():
        if not isinstance(config, dict): continue
        volumes = config.get("volumes", [])
        if not isinstance(volumes, list): continue
        
        for vol in volumes:
            vol_str = str(vol)
            
            # CRITICAL patterns
            if ":/var/run/docker.sock" in vol_str or ":/:" in vol_str or vol_str.startswith("/:") or "- /:" in vol_str:
                vol_type = "docker_socket_mount" if "docker.sock" in vol_str else "root_fs_mount"
                findings.append({
                    "rule": "DANGEROUS_VOLUME_MOUNT",
                    "type": vol_type,
                    "line": None,
                    "service": svc_name,
                    "volume": vol_str,
                    "description": f"Extremely dangerous volume mount detected: '{vol_str}'. Grants control over the host Docker daemon or root filesystem.",
                    "severity": "CRITICAL",
                    "recommendation": "Remove this mount immediately unless purposefully creating a highly trusted infrastructure container.",
                    "cis_benchmark": "CIS Docker Benchmark 5.5",
                    "owasp": "Docker Top 10 D05"
                })
            # HIGH patterns
            elif ":/etc:" in vol_str or ":/proc:" in vol_str or ":/sys:" in vol_str or ":/var/run:" in vol_str:
                findings.append({
                    "rule": "DANGEROUS_VOLUME_MOUNT",
                    "type": "sensitive_dir_mount",
                    "line": None,
                    "service": svc_name,
                    "volume": vol_str,
                    "description": f"Sensitive host directory mounted directly into container: '{vol_str}'.",
                    "severity": "HIGH",
                    "recommendation": "Avoid exposing core host OS directories to prevent escape and modification attacks.",
                    "cis_benchmark": "CIS Docker Benchmark 5.5",
                    "owasp": "Docker Top 10 D05"
                })
    return findings

def check_host_network(parsed_compose):
    findings = []
    services = parsed_compose.get("services", {})
    if not isinstance(services, dict): return findings
    
    for svc_name, config in services.items():
        if isinstance(config, dict) and config.get("network_mode") == "host":
            findings.append({
                "rule": "HOST_NETWORK_MODE",
                "type": "host_network_enabled",
                "line": None,
                "service": svc_name,
                "description": "Container executes in host network mode, which eliminates crucial container network isolation.",
                "severity": "HIGH",
                "recommendation": "Remove 'network_mode: host' and leverage custom bridged networks whenever possible.",
                "cis_benchmark": "CIS Docker Benchmark 5.12",
                "owasp": "Docker Top 10 D05"
            })
    return findings

def check_resource_limits(parsed_compose):
    findings = []
    services = parsed_compose.get("services", {})
    if not isinstance(services, dict): return findings
    
    for svc_name, config in services.items():
        if not isinstance(config, dict): continue
        
        deploy = config.get("deploy", {})
        if not isinstance(deploy, dict): deploy = {}
        resources = deploy.get("resources", {})
        if not isinstance(resources, dict): resources = {}
        limits = resources.get("limits", {})
        
        if not limits or not isinstance(limits, dict) or len(limits) == 0:
            findings.append({
                "rule": "MISSING_RESOURCE_LIMITS",
                "type": "no_resource_limits",
                "line": None,
                "service": svc_name,
                "description": "No resource limits defined. Unlimited resource allocations expose the host to Denial of Service (DoS) attacks from compromised containers.",
                "severity": "MEDIUM",
                "recommendation": "Add specific 'mem_limit' and 'cpus' constraints under the 'deploy' section.",
                "cis_benchmark": "CIS Docker Benchmark 5.10",
                "owasp": "Docker Top 10 D04"
            })
    return findings

def check_compose_secrets(parsed_compose):
    findings = []
    services = parsed_compose.get("services", {})
    if not isinstance(services, dict): return findings
    
    kw_pattern = re.compile("|".join(SENSITIVE_KEYWORDS), re.IGNORECASE)
    
    for svc_name, config in services.items():
        if not isinstance(config, dict): continue
        env = config.get("environment", {})
        
        env_dict = {}
        if isinstance(env, dict):
            env_dict = env
        elif isinstance(env, list):
            for e in env:
                if "=" in str(e):
                    k, v = str(e).split("=", 1)
                    env_dict[k] = v
                    
        for k, v in env_dict.items():
            if not v: continue
            
            match = kw_pattern.search(str(k))
            if match:
                findings.append({
                    "rule": "COMPOSE_HARDCODED_SECRET",
                    "type": "hardcoded_env_secret",
                    "line": None,
                    "service": svc_name,
                    "matched_keyword": match.group(0),
                    "description": f"Hardcoded secret heavily suspected in compose environment variables matching key '{k}'.",
                    "severity": "HIGH",
                    "recommendation": "Use external .env files or Docker Swarm secrets. Do not commit sensitive keys directly into yaml structures.",
                    "cis_benchmark": "CIS Docker Benchmark 4.10",
                    "owasp": "Docker Top 10 D02"
                })
    return findings

def check_unsafe_port_binding(parsed_compose):
    findings = []
    services = parsed_compose.get("services", {})
    if not isinstance(services, dict): return findings
    
    for svc_name, config in services.items():
        if not isinstance(config, dict): continue
        ports = config.get("ports", [])
        if not isinstance(ports, list): continue
        
        for port in ports:
            port_str = str(port)
            parts = port_str.split(":")
            
            if port_str.startswith("0.0.0.0:"):
                findings.append({
                    "rule": "UNSAFE_PORT_BINDING",
                    "type": "explicit_all_interfaces",
                    "line": None,
                    "service": svc_name,
                    "port_mapping": port_str,
                    "description": f"Port natively bound to explicitly 0.0.0.0: '{port_str}'. This surfaces the service directly to all host network interfaces.",
                    "severity": "HIGH",
                    "recommendation": "Bind purely to localhost (e.g. 127.0.0.1:port:port) if outer access isn't required.",
                    "cis_benchmark": "CIS Docker Benchmark 5.7",
                    "owasp": "Docker Top 10 D05"
                })
            elif "." not in parts[0] and parts[0] != "127.0.0.1": 
                # Meaning it implicitly binds to all interfaces because no specific IP like 127.0.0.1 is defined.
                findings.append({
                    "rule": "UNSAFE_PORT_BINDING",
                    "type": "implicit_all_interfaces",
                    "line": None,
                    "service": svc_name,
                    "port_mapping": port_str,
                    "description": f"Implicit port binding to all interfaces detected: '{port_str}'. Missing specific host IP binding natively maps to 0.0.0.0.",
                    "severity": "MEDIUM",
                    "recommendation": "Declare a specific secured host IP address or isolate the service dynamically behind a load balancer network.",
                    "cis_benchmark": "CIS Docker Benchmark 5.7",
                    "owasp": "Docker Top 10 D05"
                })
    return findings

def run_all_compose_rules(parsed_compose):
    findings = []
    findings += check_privileged_mode(parsed_compose)
    findings += check_dangerous_volumes(parsed_compose)
    findings += check_host_network(parsed_compose)
    findings += check_resource_limits(parsed_compose)
    findings += check_compose_secrets(parsed_compose)
    findings += check_unsafe_port_binding(parsed_compose)
    return findings
