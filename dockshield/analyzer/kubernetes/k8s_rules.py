import re

try:
    from analyzer.rules.secret_check import SENSITIVE_KEYWORDS
except ImportError:
    SENSITIVE_KEYWORDS = [
        "PASSWORD", "PASSWD", "SECRET", "API_KEY", "TOKEN",
        "AUTH", "PRIVATE_KEY", "ACCESS_KEY", "DB_PASS",
        "DATABASE_PASSWORD", "AWS_SECRET", "CREDENTIALS",
        "DB_PASSWORD", "APP_SECRET", "CLIENT_SECRET",
        "ENCRYPTION_KEY", "JWT_SECRET", "MASTER_KEY",
        "STRIPE_KEY", "SENDGRID_KEY", "TWILIO_TOKEN",
        "GITHUB_TOKEN", "SLACK_TOKEN", "WEBHOOK_SECRET"
    ]

def check_k8s_root_user(pod_specs):
    findings = []
    for p in pod_specs:
        kind = p.get("kind")
        name = p.get("name")
        for c in p.get("containers", []):
            if not isinstance(c, dict): continue
            
            sc = c.get("securityContext", {})
            run_as_user = sc.get("runAsUser")
            run_as_non_root = sc.get("runAsNonRoot")
            
            if run_as_user == 0:
                findings.append({
                    "rule": "K8S_ROOT_EXECUTION",
                    "type": "explicit_root",
                    "resource_kind": kind,
                    "resource_name": name,
                    "line": None,
                    "description": "Container explicitly configured to run natively as host root (runAsUser: 0).",
                    "severity": "HIGH",
                    "recommendation": "Configure 'runAsUser' to a non-zero, unprivileged UID.",
                    "cis_benchmark": "CIS Kubernetes Benchmark 5.2.6",
                    "owasp": "Docker Top 10 D04"
                })
            elif run_as_non_root is False:
                findings.append({
                    "rule": "K8S_ROOT_EXECUTION",
                    "type": "non_root_disabled",
                    "resource_kind": kind,
                    "resource_name": name,
                    "line": None,
                    "description": "Container explicitly disables 'runAsNonRoot', deliberately clearing the path for root execution.",
                    "severity": "HIGH",
                    "recommendation": "Remove 'runAsNonRoot: false' and ensure containers structurally drop root privileges.",
                    "cis_benchmark": "CIS Kubernetes Benchmark 5.2.6",
                    "owasp": "Docker Top 10 D04"
                })
            elif run_as_user is None and run_as_non_root is None:
                findings.append({
                    "rule": "K8S_ROOT_EXECUTION",
                    "type": "missing_user_context",
                    "resource_kind": kind,
                    "resource_name": name,
                    "line": None,
                    "description": "Missing explicit user context mappings. Container will fall back to Docker daemon default root execution if unchecked.",
                    "severity": "MEDIUM",
                    "recommendation": "Architecturally set 'runAsNonRoot: true' in the strict container container's securityContext.",
                    "cis_benchmark": "CIS Kubernetes Benchmark 5.2.6",
                    "owasp": "Docker Top 10 D04"
                })
    return findings

def check_k8s_privileged(pod_specs):
    findings = []
    for p in pod_specs:
        for c in p.get("containers", []):
            if not isinstance(c, dict): continue
            
            if c.get("securityContext", {}).get("privileged") is True:
                findings.append({
                    "rule": "K8S_PRIVILEGED_CONTAINER",
                    "type": "privileged_mode_enabled",
                    "resource_kind": p.get("kind"),
                    "resource_name": p.get("name"),
                    "line": None,
                    "description": "Container bypasses all protections via privileged mode, granting dangerous extensive host level physical access.",
                    "severity": "CRITICAL",
                    "recommendation": "Strip the 'privileged: true' tag entirely. Audit specific isolated capabilities through 'cap_add'.",
                    "cis_benchmark": "CIS Kubernetes Benchmark 5.2.1",
                    "owasp": "Docker Top 10 D04"
                })
    return findings

def check_privilege_escalation(pod_specs):
    findings = []
    for p in pod_specs:
        for c in p.get("containers", []):
            if not isinstance(c, dict): continue
            
            allow = c.get("securityContext", {}).get("allowPrivilegeEscalation")
            
            if allow is True:
                findings.append({
                    "rule": "K8S_PRIVILEGE_ESCALATION",
                    "type": "escalation_enabled",
                    "resource_kind": p.get("kind"),
                    "resource_name": p.get("name"),
                    "line": None,
                    "description": "Container explicitly authorizes inner-process privilege escalation (setuid/setgid).",
                    "severity": "HIGH",
                    "recommendation": "Re-map system calls and establish 'allowPrivilegeEscalation: false'.",
                    "cis_benchmark": "CIS Kubernetes Benchmark 5.2.5",
                    "owasp": "Docker Top 10 D04"
                })
            elif allow is None:
                findings.append({
                    "rule": "K8S_PRIVILEGE_ESCALATION",
                    "type": "escalation_not_disabled",
                    "resource_kind": p.get("kind"),
                    "resource_name": p.get("name"),
                    "line": None,
                    "description": "Container fails to explicitly bar privilege escalation. Kubernetes implicitly allows it by default.",
                    "severity": "MEDIUM",
                    "recommendation": "Explicitly restrict and bind 'allowPrivilegeEscalation: false'.",
                    "cis_benchmark": "CIS Kubernetes Benchmark 5.2.5",
                    "owasp": "Docker Top 10 D04"
                })
    return findings

def check_k8s_secrets(pod_specs):
    findings = []
    kw_pattern = re.compile("|".join(SENSITIVE_KEYWORDS), re.IGNORECASE)
    
    for p in pod_specs:
        for c in p.get("containers", []):
            if not isinstance(c, dict): continue
            
            env_list = c.get("env", [])
            if not isinstance(env_list, list): continue
            
            for env in env_list:
                if not isinstance(env, dict): continue
                
                # Check for explicit value definitions overriding valueFrom patterns
                if "value" in env:
                    name = env.get("name", "")
                    val = env.get("value")
                    
                    if val is not None and kw_pattern.search(str(name)):
                        findings.append({
                            "rule": "K8S_HARDCODED_SECRET",
                            "type": "hardcoded_env_secret",
                            "resource_kind": p.get("kind"),
                            "resource_name": p.get("name"),
                            "line": None,
                            "description": f"Hardcoded static credential bypass detected inside environment variable mapping '{name}'.",
                            "severity": "HIGH",
                            "recommendation": "Destroy the hardcoded string structure immediately. Architect and bind a valid secretKeyRef tied through 'valueFrom'.",
                            "cis_benchmark": "CIS Kubernetes Benchmark 5.4.1",
                            "owasp": "Docker Top 10 D02"
                        })
    return findings

def check_k8s_resource_limits(pod_specs):
    findings = []
    for p in pod_specs:
        for c in p.get("containers", []):
            if not isinstance(c, dict): continue
            
            res = c.get("resources", {})
            limits = res.get("limits", {})
            
            if not isinstance(res, dict) or not isinstance(limits, dict) or ("memory" not in limits and "cpu" not in limits):
                findings.append({
                    "rule": "K8S_MISSING_RESOURCE_LIMITS",
                    "type": "no_resource_limits",
                    "resource_kind": p.get("kind"),
                    "resource_name": p.get("name"),
                    "line": None,
                    "description": "Container operates fully unbound without defined memory or CPU resource limits, enabling massive internal DoS attack vectors.",
                    "severity": "MEDIUM",
                    "recommendation": "Lock down explicit CPU and Memory thresholds directly inside the 'resources -> limits' block.",
                    "cis_benchmark": "CIS Kubernetes Benchmark 5.2.4",
                    "owasp": "Docker Top 10 D04"
                })
    return findings

def check_host_namespaces(pod_specs):
    findings = []
    for p in pod_specs:
        spec = p.get("spec", {})
        if not isinstance(spec, dict): continue
        
        kind = p.get("kind")
        name = p.get("name")
        
        if spec.get("hostPID") is True:
            findings.append({
                "rule": "K8S_HOST_PID_SHARING",
                "type": "host_pid_enabled",
                "resource_kind": kind,
                "resource_name": name,
                "line": None,
                "description": "Pod implicitly binds onto and unmasks the base-root host PID namespace, risking lateral process hijacking attacks natively.",
                "severity": "CRITICAL",
                "recommendation": "Strip the 'hostPID: true' binding configuration natively.",
                "cis_benchmark": "CIS Kubernetes Benchmark 5.2.2",
                "owasp": "Docker Top 10 D04"
            })
            
        if spec.get("hostIPC") is True:
            findings.append({
                "rule": "K8S_HOST_IPC_SHARING",
                "type": "host_ipc_enabled",
                "resource_kind": kind,
                "resource_name": name,
                "line": None,
                "description": "Pod actively manipulates the host IPC bounds, creating direct threat vectors globally across local nodes.",
                "severity": "CRITICAL",
                "recommendation": "Execute a purge of explicitly labeled 'hostIPC: true' bounds.",
                "cis_benchmark": "CIS Kubernetes Benchmark 5.2.3",
                "owasp": "Docker Top 10 D04"
            })
            
        if spec.get("hostNetwork") is True:
            findings.append({
                "rule": "K8S_HOST_NETWORK",
                "type": "host_network_enabled",
                "resource_kind": kind,
                "resource_name": name,
                "line": None,
                "description": "Pod ignores bridging and latches into the pure host network space directly.",
                "severity": "HIGH",
                "recommendation": "Sever the 'hostNetwork: true' override constraint immediately.",
                "cis_benchmark": "CIS Kubernetes Benchmark 5.2.4",
                "owasp": "Docker Top 10 D05"
            })
    return findings

def run_all_k8s_rules(pod_specs):
    findings = []
    findings += check_k8s_root_user(pod_specs)
    findings += check_k8s_privileged(pod_specs)
    findings += check_privilege_escalation(pod_specs)
    findings += check_k8s_secrets(pod_specs)
    findings += check_k8s_resource_limits(pod_specs)
    findings += check_host_namespaces(pod_specs)
    return findings
