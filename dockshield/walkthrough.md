# DockShield v2.0.0 — Complete Feature Reference & Architecture Guide

DockShield is a **static security analysis framework** for containerized environments. It reads configuration files used in Docker and Kubernetes workflows, detects misconfigurations and security vulnerabilities without ever running a container, and produces compliance-enriched reports with actionable remediation advice.

---

## Table of Contents

1. [How DockShield Works — End-to-End Pipeline](#1-how-dockshield-works--end-to-end-pipeline)
2. [Supported File Types](#2-supported-file-types)
3. [Dockerfile Analysis Module](#3-dockerfile-analysis-module)
4. [Docker Compose Analysis Module](#4-docker-compose-analysis-module)
5. [Environment File Analysis Module](#5-environment-file-analysis-module)
6. [Kubernetes Manifest Analysis Module](#6-kubernetes-manifest-analysis-module)
7. [Compliance Enrichment Layer](#7-compliance-enrichment-layer)
8. [Risk Scoring Engine](#8-risk-scoring-engine)
9. [Reporting System](#9-reporting-system)
10. [CLI Interface & Batch Scanning](#10-cli-interface--batch-scanning)
11. [CI/CD Strict Mode](#11-cicd-strict-mode)
12. [Keyword & Topic Glossary](#12-keyword--topic-glossary)

---

## 1. How DockShield Works — End-to-End Pipeline

DockShield follows a five-stage pipeline for every scan:

```mermaid
flowchart LR
    A[Parse Files] --> B[Run Security Rules]
    B --> C[Enrich with Compliance]
    C --> D[Calculate Risk Scores]
    D --> E[Generate Reports]
```

### Stage 1: Parsing
Each file type has a dedicated **parser** that reads the raw file and converts it into a structured Python data format (list of tuples, dictionaries, etc.). The parser never executes anything — it only reads and structures data.

### Stage 2: Rule Execution
Security **rule functions** receive the parsed data and check for specific vulnerability patterns. Each rule returns a list of **findings** — dictionaries containing the rule name, severity, description, line number, and remediation advice.

### Stage 3: Compliance Enrichment
All findings are passed through two compliance mappers:
- **CIS Benchmark Mapper** — adds the exact CIS Docker/Kubernetes Benchmark control ID, title, level, and description
- **OWASP Mapper** — maps findings to the OWASP Docker Top 10 threat categories

### Stage 4: Risk Scoring
A CVSS-inspired numerical scoring algorithm calculates a 0.0–10.0 risk score for each finding based on its severity and rule-specific exploitability multiplier. An overall weighted score is also computed for the entire scan.

### Stage 5: Report Generation
Three output formats are produced simultaneously:
- **JSON** — machine-readable for CI/CD integrations
- **HTML** — visual premium report for stakeholders
- **Terminal** — color-coded console output for developers

---

## 2. Supported File Types

| File Type | Extensions Detected | Parser Module |
|-----------|-------------------|---------------|
| Dockerfile | `Dockerfile`, `*.dockerfile` | `analyzer/parser.py` |
| Docker Compose | `docker-compose.yml`, `docker-compose.yaml`, `compose.yml`, `compose.yaml` | `analyzer/compose/compose_parser.py` |
| Environment Files | `.env`, `*.env` | `analyzer/envfile/env_parser.py` |
| Kubernetes Manifests | `*.yaml`, `*.yml` (with `apiVersion` + `kind` fields) | `analyzer/kubernetes/k8s_parser.py` |

---

## 3. Dockerfile Analysis Module

**What is a Dockerfile?**
A Dockerfile is a text file containing a sequence of instructions (`FROM`, `RUN`, `COPY`, `ENV`, `EXPOSE`, `USER`, etc.) that Docker reads to automatically build a container image. Each instruction creates a layer in the final image.

### 3.1 Parser — `analyzer/parser.py`

**How it works:**
1. Opens the Dockerfile and reads every line
2. Strips whitespace, skips blank lines and comments (lines starting with `#`)
3. Extracts the instruction keyword (e.g., `FROM`, `RUN`, `COPY`)
4. Returns a list of tuples: `(line_number, instruction, full_line_text)`

This structured format allows each rule engine to efficiently scan for specific instruction patterns.

### 3.2 Security Rules

#### Rule: ROOT_USER — [root_check.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/analyzer/rules/root_check.py)

**What it detects:**
- **Explicit root**: A `USER root` instruction that forces the container to run as the root (administrator) user
- **Implicit root**: No `USER` instruction exists at all — Docker defaults to root when none is specified

**Why it matters:**
If an attacker exploits a vulnerability inside a container running as root, they gain maximum privileges. This can lead to container escape (breaking out of the container onto the host machine), data theft, or denial of service.

**Severity:** MEDIUM (root inside a container is dangerous but mitigated by container namespace isolation — it's not the same as root on the host)

---

#### Rule: HARDCODED_SECRET — [secret_check.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/analyzer/rules/secret_check.py)

**What it detects:**
Scans `ENV` and `ARG` instructions for variable names matching a list of sensitive keywords:
`PASSWORD`, `PASSWD`, `SECRET`, `API_KEY`, `TOKEN`, `AUTH`, `PRIVATE_KEY`, `ACCESS_KEY`, `DB_PASS`, `DATABASE_PASSWORD`, `AWS_SECRET`, `CREDENTIALS`, `DB_PASSWORD`, `APP_SECRET`, `CLIENT_SECRET`, `ENCRYPTION_KEY`, `JWT_SECRET`, `MASTER_KEY`

**How it works:**
1. Compiles all keywords into a single regex pattern
2. For each `ENV` or `ARG` instruction, checks if the variable name matches any keyword
3. Only flags if a value is actually assigned (e.g., `ENV API_KEY=abc123` is flagged, but `ENV API_KEY` alone is not)

**Why it matters:**
Docker images are built in layers. Every `ENV` or `ARG` instruction with a value is permanently baked into the image history. Even if you delete the variable in a later layer, it can be recovered using `docker history`. Anyone who pulls the image can extract the secret.

**Severity:** HIGH (directly exploitable — an attacker with image access immediately gains the credential)

---

#### Rule: INSECURE_PORT — [port_check.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/analyzer/rules/port_check.py)

**What it detects:**
Scans `EXPOSE` instructions for ports associated with known risky services:

| Port | Service | Severity |
|------|---------|----------|
| 22 | SSH | CRITICAL |
| 23 | Telnet | CRITICAL |
| 3389 | RDP | CRITICAL |
| 3306 | MySQL | HIGH |
| 5432 | PostgreSQL | HIGH |
| 6379 | Redis | HIGH |
| 27017 | MongoDB | HIGH |
| 8080, 8443, 9090 | HTTP Alt / HTTPS Alt / Monitoring | MEDIUM |

**Why it matters:**
Exposing database or remote-access ports makes them reachable from outside the container network. An attacker can directly connect to MySQL, Redis, or SSH without needing to exploit the application first.

---

#### Rule: RISKY_BASE_IMAGE — [base_image_check.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/analyzer/rules/base_image_check.py)

**What it detects:**
- **`:latest` tag**: A `FROM` instruction using `image:latest` instead of a pinned version (e.g., `image:3.12-slim`)
- **End-of-Life (EOL) images**: Base images using versions that no longer receive security patches (e.g., `python:2.7`, `node:10`, `ubuntu:18.04`)

**Why it matters:**
- `:latest` makes builds **non-reproducible** — the exact same Dockerfile can produce different images on different days
- EOL images contain **known unpatched CVEs** (Common Vulnerabilities and Exposures) that will never be fixed

**Severity:** MEDIUM

---

#### Rule: SUPPLY_CHAIN_ATTACK — [supply_chain_check.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/analyzer/rules/supply_chain_check.py)

**What it detects:**
- **curl/wget pipe to shell**: Patterns like `RUN curl https://... | bash` — downloading and immediately executing remote scripts without verification
- **Remote ADD**: Using `ADD http://...` to fetch remote archives directly into the image without checksum verification

**Why it matters:**
If the remote server is compromised, the attacker's malicious code executes inside your image build with no validation. This is the most common Docker supply chain attack vector.

**Severity:** HIGH

---

#### Rule: SENSITIVE_FILE_COPY — [sensitive_copy_check.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/analyzer/rules/sensitive_copy_check.py)

**What it detects:**
`COPY` or `ADD` instructions that include sensitive file patterns:
`.ssh` directories, `id_rsa` private keys, `.env` files, `.pem` certificates, `.key` files, `htpasswd` files, and `credentials` files.

**Why it matters:**
Baking SSH private keys or TLS certificates into a container image means anyone who pulls the image gains access to those credentials.

**Severity:** HIGH

---

#### Rule: MULTISTAGE_CHECK — [multistage_check.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/analyzer/rules/multistage_check.py)

**What is multistage building?**
A Dockerfile can contain multiple `FROM` instructions. Each one starts a new "stage." Only the **last stage** produces the final image. Earlier stages (called "builder" stages) are discarded.

**What it does:**
1. `get_stage_map()` scans all `FROM` instructions to build a map of which lines belong to which stage and whether each stage is the final one
2. `enrich_findings_with_stage()` tags each finding with its stage name and whether it's in the final image
3. **Severity Downgrade**: If a vulnerability (e.g., a hardcoded secret) exists only in a builder stage that gets discarded, the severity is automatically downgraded from HIGH to MEDIUM, because the secret won't be present in the deployed image

**Why it matters:**
Without this context awareness, DockShield would over-report — flagging secrets in builder stages as equally dangerous as secrets in the final image. This reduces false positives and gives developers accurate priority guidance.

---

## 4. Docker Compose Analysis Module

**What is Docker Compose?**
Docker Compose is a tool for defining and running multi-container applications. A `docker-compose.yml` file describes services (containers), their configurations, networks, volumes, and environment variables.

### 4.1 Parser — [compose_parser.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/analyzer/compose/compose_parser.py)

**How it works:**
1. Uses `yaml.safe_load()` to parse the YAML file safely (no code execution)
2. Extracts the `services` dictionary
3. Returns a structured result with `raw` data, `services`, and `parse_error` (None if successful)
4. If PyYAML is not installed, returns a graceful error message instead of crashing

### 4.2 Security Rules — [compose_rules.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/analyzer/compose/compose_rules.py)

#### Rule: PRIVILEGED_CONTAINER
**Detects:** `privileged: true` on any service
**Risk:** Grants the container full access to all host devices and capabilities — effectively removing all container isolation. An attacker inside a privileged container can directly access the host kernel.
**Severity:** CRITICAL

#### Rule: DANGEROUS_VOLUME_MOUNT
**Detects:**
- Docker socket mount (`/var/run/docker.sock`) — **CRITICAL**: gives the container full control over the Docker daemon, allowing it to create/destroy any other container
- Root filesystem mount (`/:/host`) — **CRITICAL**: gives the container read/write access to the entire host disk
- Sensitive directories (`/etc`, `/proc`, `/sys`) — **HIGH**: exposes host OS configuration and process information

#### Rule: HOST_NETWORK_MODE
**Detects:** `network_mode: "host"`
**Risk:** The container shares the host's network stack directly. It can see all host traffic, bind to any port, and bypass all container network isolation. Other containers' internal traffic becomes visible.
**Severity:** HIGH

#### Rule: MISSING_RESOURCE_LIMITS
**Detects:** Services without `deploy.resources.limits` configured
**Risk:** A compromised or buggy container can consume unlimited CPU and memory, starving other containers and the host OS — a classic **Denial of Service (DoS)** vector.
**Severity:** MEDIUM

#### Rule: COMPOSE_HARDCODED_SECRET
**Detects:** Environment variables in compose files with names matching sensitive keywords (same keyword list as Dockerfile secrets)
**How it works:** Handles both dict format (`environment: {KEY: value}`) and list format (`environment: [KEY=value]`)
**Severity:** HIGH

#### Rule: UNSAFE_PORT_BINDING
**Detects:**
- Explicit `0.0.0.0:port:port` binding — **HIGH**: deliberately exposes the service on all network interfaces
- Implicit all-interface binding (`port:port` without IP) — **MEDIUM**: Docker silently binds to all interfaces by default

---

## 5. Environment File Analysis Module

**What is a .env file?**
A `.env` file stores configuration variables as `KEY=VALUE` pairs. Docker Compose and many frameworks automatically load these files. Developers frequently commit them to Git accidentally, exposing production credentials.

### 5.1 Parser — [env_parser.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/analyzer/envfile/env_parser.py)

**How it works:**
1. Reads the file line by line
2. Skips blank lines and comments (`#`)
3. Splits on the first `=` sign (handles values containing `=`)
4. Strips encapsulating quotes (`"value"` or `'value'`)
5. Returns structured dicts: `{line_number, key, value, raw_line}`

### 5.2 Security Rules — [env_rules.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/analyzer/envfile/env_rules.py)

#### Rule: ENV_HARDCODED_SECRET (Keyword Detection)
**How it works:** Same keyword-matching approach as the Dockerfile secret check — scans variable names against the sensitive keyword regex pattern.
**Severity:** HIGH

#### Rule: ENV_HIGH_ENTROPY_VALUE (Shannon Entropy Detection)

**What is Shannon Entropy?**
Shannon entropy is a mathematical measure of randomness in a string. It calculates how unpredictable the characters are:

$$H = -\sum_{i=1}^{n} p(x_i) \cdot \log_2 p(x_i)$$

Where $p(x_i)$ is the probability of each unique character occurring.

- A string like `"password"` has low entropy (~2.75) because characters repeat
- A string like `"xK9mP2nQ7rS5t"` has high entropy (~3.8+) because characters are highly varied
- Real cryptographic keys and tokens typically score above 3.5

**How it works:**
1. Uses `collections.Counter` for an O(N) single-pass frequency count
2. Calculates Shannon entropy for each variable's value
3. Flags values with entropy >= 3.5 AND length >= 8 characters
4. **Deduplication**: If the keyword rule already flagged the same variable, the entropy rule skips it to prevent double-reporting

**Why this matters:**
A developer might name a variable `MYVAR` instead of `API_KEY` to hide its purpose. Keyword detection would miss it entirely. But if the value is `aB3xK9mP2nQ7rS5tU8vW`, the entropy score will be high enough to flag it regardless of the variable name.

**Severity:** MEDIUM (strong statistical indicator but not certain)

---

## 6. Kubernetes Manifest Analysis Module

**What is a Kubernetes manifest?**
A YAML file that defines how to deploy containers in a Kubernetes cluster. It specifies the container image, security contexts, environment variables, resource limits, and network policies. Common resource types include Pod, Deployment, DaemonSet, StatefulSet, Job, and CronJob.

### 6.1 Parser — [k8s_parser.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/analyzer/kubernetes/k8s_parser.py)

**How it works:**
1. Uses `yaml.safe_load_all()` to handle multi-document YAML files (documents separated by `---`)
2. `extract_pod_specs()` navigates the nested Kubernetes API structure to find the actual pod specifications:
   - **Pod**: `spec` directly
   - **Deployment/DaemonSet/StatefulSet/ReplicaSet**: `spec.template.spec`
   - **CronJob**: `spec.jobTemplate.spec.template.spec` (3 levels deep)
3. Returns a normalized list of pod specs with `kind`, `name`, `spec`, and `containers` fields

### 6.2 Security Rules — [k8s_rules.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/analyzer/kubernetes/k8s_rules.py)

#### Rule: K8S_ROOT_EXECUTION
**Detects three conditions:**
- `runAsUser: 0` — explicitly running as root (**HIGH**)
- `runAsNonRoot: false` — deliberately disabling the non-root safety check (**HIGH**)
- Neither field set — container defaults to root (**MEDIUM**)

#### Rule: K8S_PRIVILEGED_CONTAINER
**Detects:** `securityContext.privileged: true`
**Severity:** CRITICAL (same impact as Docker Compose privileged mode — full host access)

#### Rule: K8S_PRIVILEGE_ESCALATION
**What is privilege escalation?**
The ability for a process running inside a container to gain higher privileges than it started with. In Linux, this happens through setuid/setgid binaries. Kubernetes allows this by default unless explicitly disabled.

**Detects:**
- `allowPrivilegeEscalation: true` — **HIGH**
- Field not set at all — **MEDIUM** (Kubernetes defaults to allowing it)

#### Rule: K8S_HARDCODED_SECRET
**Detects:** Environment variables defined with `value:` instead of `valueFrom: secretKeyRef:`
**Proper pattern:** Kubernetes provides a `Secrets` resource — environment variables should reference secrets using `valueFrom.secretKeyRef` rather than embedding plaintext values in the manifest.
**Severity:** HIGH

#### Rule: K8S_MISSING_RESOURCE_LIMITS
**Detects:** Containers without `resources.limits.memory` and `resources.limits.cpu`
**Severity:** MEDIUM

#### Rule: K8S_HOST_PID_SHARING / K8S_HOST_IPC_SHARING / K8S_HOST_NETWORK
**What are host namespaces?**
Linux namespaces are the core isolation mechanism for containers. Each container normally gets its own PID, IPC, and network namespace. Sharing these with the host removes that isolation:

| Namespace | What sharing enables | Severity |
|-----------|---------------------|----------|
| `hostPID: true` | Container can see and signal all host processes | CRITICAL |
| `hostIPC: true` | Container can read shared memory of host processes | CRITICAL |
| `hostNetwork: true` | Container shares the host's full network stack | HIGH |

---

## 7. Compliance Enrichment Layer

This layer transforms raw findings into compliance-aware security intelligence by mapping each finding to two established industry frameworks.

### 7.1 CIS Benchmark Mapper — [cis_mapper.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/compliance/cis_mapper.py)

**What is the CIS Benchmark?**
The Center for Internet Security (CIS) publishes detailed security configuration guides. The **CIS Docker Benchmark** and **CIS Kubernetes Benchmark** are the industry-standard checklists used by security auditors and compliance teams.

**How it works:**
- Maintains two dictionaries: `CIS_DOCKER_MAPPINGS` (14 rules) and `CIS_K8S_MAPPINGS` (8 rules)
- Each mapping contains: `control_id`, `title`, `level` (1 = essential, 2 = defense-in-depth), and `description`
- The `enrich_with_cis()` function replaces the simple string `cis_benchmark` field with the full reference dictionary

**Example mapping:**
```
PRIVILEGED_CONTAINER → CIS Docker Benchmark 5.4
  Title: "Privileged mode"
  Level: 1
  Description: "Restrict containers from acquiring additional privileges"
```

### 7.2 OWASP Docker Top 10 Mapper — [owasp_mapper.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/compliance/owasp_mapper.py)

**What is the OWASP Docker Top 10?**
The Open Web Application Security Project (OWASP) defines the ten most critical security risks for Docker deployments:

| Code | Category | Rules Mapped |
|------|----------|-------------|
| D01 | Secure User Mapping | ROOT_USER, K8S_ROOT_EXECUTION |
| D03 | Network Segmentation | INSECURE_PORT, HOST_NETWORK_MODE, K8S_HOST_NETWORK, UNSAFE_PORT_BINDING |
| D05 | Maintain Security Contexts | PRIVILEGED_CONTAINER, DANGEROUS_VOLUME_MOUNT, K8S_PRIVILEGED_CONTAINER, K8S_PRIVILEGE_ESCALATION, K8S_HOST_PID_SHARING, K8S_HOST_IPC_SHARING |
| D06 | Protect Secrets | HARDCODED_SECRET, SENSITIVE_FILE_COPY, COMPOSE_HARDCODED_SECRET, ENV_HARDCODED_SECRET, ENV_HIGH_ENTROPY_VALUE, K8S_HARDCODED_SECRET |
| D07 | Resource Protection | MISSING_RESOURCE_LIMITS, K8S_MISSING_RESOURCE_LIMITS |
| D08 | Image Integrity & Origin | RISKY_BASE_IMAGE, SUPPLY_CHAIN_ATTACK |

---

## 8. Risk Scoring Engine

### [risk_scorer.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/compliance/risk_scorer.py)

**What is CVSS?**
The Common Vulnerability Scoring System is the industry-standard framework for rating the severity of security vulnerabilities on a 0.0–10.0 scale. DockShield implements a CVSS-inspired scoring model.

### 8.1 Base Scores (by severity label)

| Severity | Base Score | Meaning |
|----------|-----------|---------|
| CRITICAL | 9.5 | Immediate exploitability, full system compromise |
| HIGH | 7.5 | Significant risk, direct exploitation possible |
| MEDIUM | 5.0 | Moderate risk, requires additional conditions |
| LOW | 2.5 | Minimal direct impact |
| SAFE | 0.0 | No risk detected |

### 8.2 Rule Multipliers (exploitability adjustment)

Each rule has a multiplier between 0.8 and 1.22 that adjusts the base score based on how directly exploitable the vulnerability is:

| Multiplier | Rules | Rationale |
|-----------|-------|-----------|
| **1.22** | HARDCODED_SECRET, ENV_HARDCODED_SECRET, COMPOSE_HARDCODED_SECRET, K8S_HARDCODED_SECRET, HOST_NETWORK_MODE, K8S_HOST_NETWORK | Directly exploitable with zero additional steps. A leaked credential = instant compromise. |
| **1.0** | PRIVILEGED_CONTAINER, DANGEROUS_VOLUME_MOUNT, K8S_HOST_PID_SHARING, K8S_HOST_IPC_SHARING, K8S_PRIVILEGED_CONTAINER | Full host access or process manipulation |
| **0.9** | ROOT_USER, SUPPLY_CHAIN_ATTACK, K8S_ROOT_EXECUTION, K8S_PRIVILEGE_ESCALATION | Dangerous but requires an additional exploit to fully leverage |
| **0.85** | INSECURE_PORT, SENSITIVE_FILE_COPY, ENV_HIGH_ENTROPY_VALUE, UNSAFE_PORT_BINDING | Increases attack surface but isn't directly exploitable alone |
| **0.8** | RISKY_BASE_IMAGE, MISSING_RESOURCE_LIMITS, K8S_MISSING_RESOURCE_LIMITS | Architectural weakness, not an immediate exploit vector |

### 8.3 Score Calculation

**Per-finding score:**
```
score = min(base_score × multiplier, 10.0)
```

**Example:** `HARDCODED_SECRET` with severity `HIGH`:
```
score = min(7.5 × 1.22, 10.0) = min(9.15, 10.0) = 9.2
```
This correctly pushes hardcoded secrets into the CRITICAL risk band (9.0+).

**Overall score (entire scan):**
```
overall = (max_score × 0.6) + (mean_score × 0.4)
```

This formula ensures that **a single critical vulnerability dominates the score** (60% weight) while still reflecting the overall security posture (40% weight). A project with one CRITICAL and twenty LOW findings will still score HIGH, not MEDIUM.

### 8.4 Score-to-Label Mapping

| Score Range | Label |
|------------|-------|
| 9.0 – 10.0 | CRITICAL |
| 7.0 – 8.9 | HIGH |
| 4.0 – 6.9 | MEDIUM |
| 0.1 – 3.9 | LOW |
| 0.0 | SAFE |

---

## 9. Reporting System

### 9.1 JSON Report — [json_reporter.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/reporter/json_reporter.py)

Generates a structured JSON file containing the complete scan results. This format is designed for:
- CI/CD pipeline parsing
- Integration with SIEM (Security Information and Event Management) platforms
- Programmatic analysis and dashboarding

**Output path:** `output/dockshield_report.json`

### 9.2 HTML Report — [html_reporter.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/reporter/html_reporter.py) + [report_template.html](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/templates/report_template.html)

Renders a premium visual HTML report using Jinja2 templating. Features:
- **Self-contained**: All CSS is inline — no external dependencies. Opens in any browser offline.
- **Dark theme** with color-coded severity badges (dark red for CRITICAL through green for SAFE)
- **Dashboard section** with overall severity, risk score, and severity count cards
- **Findings grouped by file type** with full compliance metadata displayed per finding
- **Green recommendation boxes** for each finding with actionable remediation steps
- **Graceful degradation**: If Jinja2 is not installed, the tool skips HTML generation without crashing

**Output path:** `output/dockshield_report.html`

### 9.3 Terminal Report — [terminal_reporter.py](file:///c:/Users/N.%20karthikeya/OneDrive/Desktop/Minor%20project/dockerguard/dockshield/reporter/terminal_reporter.py)

Color-coded console output using the `colorama` library:
- CRITICAL = bright red, HIGH = red, MEDIUM = yellow, LOW = cyan, SAFE = green
- Findings grouped by file type with section headers
- Displays CIS benchmark reference, OWASP category, risk score, and stage info per finding
- Uses only ASCII characters to prevent Unicode crashes when output is redirected to files (CI/CD pipelines)

---

## 10. CLI Interface & Batch Scanning

### Usage Examples

```bash
# Scan a single Dockerfile
python dockshield.py --file Dockerfile

# Scan a compose file
python dockshield.py --compose docker-compose.yml

# Scan an environment file
python dockshield.py --env .env

# Scan a Kubernetes manifest
python dockshield.py --k8s deployment.yaml

# Scan multiple files simultaneously
python dockshield.py --file Dockerfile --compose docker-compose.yml --env .env --k8s k8s.yaml

# Batch scan an entire directory recursively
python dockshield.py --dir ./my-project

# Custom output paths
python dockshield.py --file Dockerfile --output reports/scan.json --html reports/scan.html

# CI/CD mode (exits with code 1 on CRITICAL/HIGH)
python dockshield.py --dir ./my-project --strict
```

### Batch Directory Scanning (`--dir`)

When given a directory path, DockShield:
1. Recursively walks the directory tree using `os.walk()`
2. **Prunes ignored directories** automatically: `.git`, `node_modules`, `venv`, `.venv`, `__pycache__`, `.tox`, `.mypy_cache`, `.pytest_cache`, `dist`, `build`, `.eggs`, `.idea`, `.vscode`, `vendor`, `bower_components`
3. Auto-detects file types by name/extension
4. For `.yaml`/`.yml` files, reads the first 1024 bytes to check for `apiVersion:` and `kind:` fields to distinguish Kubernetes manifests from other YAML files
5. Runs the appropriate analysis pipeline for each detected file
6. Aggregates all findings into a single unified report

---

## 11. CI/CD Strict Mode

When `--strict` is passed:
- If the overall severity is **CRITICAL** or **HIGH**: prints a blocking message and exits with code `1` (non-zero = failure in CI/CD)
- If the overall severity is MEDIUM, LOW, or SAFE: prints an approval message and exits with code `0`

This enables DockShield to act as a **quality gate** in CI/CD pipelines — automatically blocking deployments that contain critical security misconfigurations.

---

## 12. Keyword & Topic Glossary

| Term | Definition |
|------|-----------|
| **Container** | A lightweight, isolated process running on a shared OS kernel. Unlike VMs, containers share the host kernel but have isolated filesystems, networks, and process spaces. |
| **Docker Image** | A read-only template containing application code, runtime, libraries, and configuration. Built from a Dockerfile. Images are composed of stacked layers. |
| **Docker Daemon** | The background service (`dockerd`) that manages containers. Mounting its socket (`/var/run/docker.sock`) gives full control over all containers. |
| **Namespace** | A Linux kernel feature that isolates container resources (PID, network, IPC, mount, user). Breaking namespace isolation = container escape. |
| **Privilege Escalation** | Gaining higher permissions than originally granted. In containers, this means going from unprivileged user to root, or from container root to host root. |
| **Container Escape** | Breaking out of the container's isolated environment to access the host system directly. Privileged mode + root user is the easiest path. |
| **CIS Benchmark** | Industry-standard security configuration checklist published by the Center for Internet Security. Level 1 = essential, Level 2 = defense-in-depth. |
| **OWASP** | Open Web Application Security Project — a nonprofit producing security awareness documents. Their Docker Top 10 lists the most critical container risks. |
| **CVSS** | Common Vulnerability Scoring System — rates vulnerabilities on a 0.0–10.0 scale based on exploitability, impact, and scope. |
| **Shannon Entropy** | Mathematical measure of randomness/unpredictability in a string. Higher entropy = more random = more likely to be a cryptographic secret. |
| **Supply Chain Attack** | Compromising a software dependency or build tool to inject malicious code. In Docker, this often means fetching unverified scripts during image build. |
| **Static Analysis** | Examining code/configuration without executing it. DockShield never runs containers — it only reads files. |
| **DoS (Denial of Service)** | An attack that makes a service unavailable by exhausting its resources (CPU, memory, network). Missing resource limits enable this. |
| **Jinja2** | A Python templating engine used to generate the HTML report by injecting scan data into an HTML template. |
| **PyYAML** | A Python library for parsing YAML files. Required for Compose and Kubernetes scanning. DockShield gracefully degrades if it's not installed. |
| **secretKeyRef** | The Kubernetes-native way to reference secrets stored in the cluster's Secrets API, rather than embedding them as plaintext in manifests. |

---

## Architecture Summary

```
dockshield/
├── dockshield.py                  # Main CLI entry point
├── analyzer/
│   ├── parser.py                  # Dockerfile parser
│   ├── aggregator.py              # Combines all findings + enrichment
│   ├── rules/
│   │   ├── root_check.py          # ROOT_USER rule
│   │   ├── secret_check.py        # HARDCODED_SECRET rule
│   │   ├── port_check.py          # INSECURE_PORT rule
│   │   ├── base_image_check.py    # RISKY_BASE_IMAGE rule
│   │   ├── supply_chain_check.py  # SUPPLY_CHAIN_ATTACK rule
│   │   ├── sensitive_copy_check.py# SENSITIVE_FILE_COPY rule
│   │   └── multistage_check.py    # Stage awareness enrichment
│   ├── compose/
│   │   ├── compose_parser.py      # YAML parser for compose
│   │   └── compose_rules.py       # 6 compose security rules
│   ├── envfile/
│   │   ├── env_parser.py          # .env file parser
│   │   └── env_rules.py           # Keyword + entropy detection
│   └── kubernetes/
│       ├── k8s_parser.py          # K8s YAML parser + pod spec extractor
│       └── k8s_rules.py           # 6 K8s security rules
├── compliance/
│   ├── cis_mapper.py              # CIS Benchmark enrichment
│   ├── owasp_mapper.py            # OWASP Docker Top 10 enrichment
│   └── risk_scorer.py             # CVSS-inspired numerical scoring
├── reporter/
│   ├── json_reporter.py           # JSON output generator
│   ├── html_reporter.py           # HTML report generator (Jinja2)
│   └── terminal_reporter.py       # Color-coded console output
├── templates/
│   └── report_template.html       # Jinja2 HTML template
└── output/
    ├── dockshield_report.json     # Generated JSON report
    └── dockshield_report.html     # Generated HTML report
```
