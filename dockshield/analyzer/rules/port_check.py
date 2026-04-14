import re

RISKY_PORTS = {
    22: {"service": "SSH", "severity": "CRITICAL"},
    23: {"service": "Telnet", "severity": "CRITICAL"},
    2375: {"service": "Docker daemon unencrypted", "severity": "CRITICAL"},
    2376: {"service": "Docker daemon TLS", "severity": "HIGH"},
    3306: {"service": "MySQL", "severity": "HIGH"},
    5432: {"service": "PostgreSQL", "severity": "HIGH"},
    27017: {"service": "MongoDB", "severity": "HIGH"},
    6379: {"service": "Redis", "severity": "HIGH"},
    5900: {"service": "VNC", "severity": "HIGH"},
    8080: {"service": "HTTP alternate", "severity": "MEDIUM"},
    8443: {"service": "HTTPS alternate", "severity": "MEDIUM"}
}

def check_ports(parsed_lines):
    """
    Checks for risky port exposures using the EXPOSE instruction.
    Returns a list of findings.
    """
    findings = []
    
    # ── Step 1: Scan each parsed line ──────────────────────────────────
    for line_number, instruction, full_line in parsed_lines:
        
        # ── Step 2: Only process EXPOSE instruction lines ──────────────
        if instruction == "EXPOSE":
            # ── Step 3: Extract port numbers using regex ────────────────
            # This matches standalone numbers followed optionally by /protocol (e.g. 3306/tcp)
            ports = re.findall(r'\b(\d+)(?:/[a-zA-Z]+)?\b', full_line)
            
            # ── Step 4: Check if any port matches RISKY_PORTS ───────────
            for port_str in ports:
                port_number = int(port_str)
                
                if port_number in RISKY_PORTS:
                    port_info = RISKY_PORTS[port_number]
                    service_name = port_info["service"]
                    severity = port_info["severity"]
                    
                    findings.append({
                        "rule": "INSECURE_PORT",
                        "type": "risky_port_exposure",
                        "line": line_number,
                        "port": port_number,
                        "service": service_name,
                        "description": f"Risky port {port_number} ({service_name}) is explicitly exposed.",
                        "severity": severity,
                        "recommendation": f"Avoid exposing {service_name} port {port_number} publicly unless functionally required. Restrict binding or use internal networks.",
                        "cis_benchmark": "CIS Docker Benchmark 5.8",
                        "owasp": "Docker Top 10 D02"
                    })
                    
    return findings
