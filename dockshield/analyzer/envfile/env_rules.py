import math
import re
from collections import Counter

# Comprehensive list of sensitive keywords expanding on the Dockerfile list
SENSITIVE_KEYWORDS = [
    "PASSWORD", "PASSWD", "SECRET", "API_KEY", "TOKEN",
    "AUTH", "PRIVATE_KEY", "ACCESS_KEY", "DB_PASS",
    "DATABASE_PASSWORD", "AWS_SECRET", "CREDENTIALS",
    "DB_PASSWORD", "APP_SECRET", "CLIENT_SECRET",
    "ENCRYPTION_KEY", "JWT_SECRET", "MASTER_KEY",
    "STRIPE_KEY", "SENDGRID_KEY", "TWILIO_TOKEN",
    "GITHUB_TOKEN", "SLACK_TOKEN", "WEBHOOK_SECRET"
]

def calculate_shannon_entropy(value_string):
    """
    Calculates the Shannon entropy score of a string.
    Higher entropy indicates more randomness, commonly representing cryptographic keys, tokens, or hashed passwords.
    """
    if not value_string:
        return 0.0
        
    length = len(value_string)
    entropy = 0.0
    
    # Single-pass frequency map via Counter (O(N) vs O(N*K))
    freq = Counter(value_string)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
        
    return entropy

# Pre-compiled module-level regex (avoids redundant recompilation per call)
_SENSITIVE_KW_PATTERN = re.compile("|".join(SENSITIVE_KEYWORDS), re.IGNORECASE)

def check_env_keywords(env_variables):
    """
    Scans environment dictionary keys against an extensive list of sensitive patterns.
    """
    findings = []
    
    for var in env_variables:
        key = var.get("key", "")
        value = var.get("value", "")
        line_num = var.get("line_number")
        
        # Only flag if value is non-empty
        if not value: 
            continue
            
        match = _SENSITIVE_KW_PATTERN.search(key)
        if match:
            findings.append({
                "rule": "ENV_HARDCODED_SECRET",
                "type": "keyword_match",
                "line": line_num,
                "key": key,
                "matched_keyword": match.group(0),
                "description": f"Hardcoded secret detected matching keyword pattern '{match.group(0)}' in variable '{key}'.",
                "severity": "HIGH",
                "recommendation": "Use a .env.example with placeholders for local development. Never commit real .env files containing live secrets to Git repositories.",
                "cis_benchmark": "CIS Docker Benchmark 4.10",
                "owasp": "Docker Top 10 D09"
            })
            
    return findings

def check_env_entropy(env_variables):
    """
    Mathematically calculates string variability within variable values to detect obfuscated secrets. 
    Effectively bypasses key-name obfuscation.
    """
    ENTROPY_THRESHOLD = 3.5
    MIN_VALUE_LENGTH = 8
    
    findings = []

    for var in env_variables:
        key = var.get("key", "")
        value = var.get("value", "")
        line_num = var.get("line_number")
        
        # Ignore extremely short limits such as "true" or "prod"
        if len(value) >= MIN_VALUE_LENGTH:
            entropy = calculate_shannon_entropy(value)
            
            if entropy >= ENTROPY_THRESHOLD:
                # If keyword detection already flagged it, skip to avoid double reporting
                if _SENSITIVE_KW_PATTERN.search(key):
                    continue
                    
                score = round(entropy, 2)
                findings.append({
                    "rule": "ENV_HIGH_ENTROPY_VALUE",
                    "type": "entropy_detection",
                    "line": line_num,
                    "key": key,
                    "entropy_score": score,
                    "description": f"High entropy value detected in variable '{key}' (entropy score: {score}). High entropy strings are statistically likely to be cryptographic keys, tokens, or passwords.",
                    "severity": "MEDIUM",
                    "recommendation": "Verify if this high-entropy string is a sensitive token or key. If it is, use a .env.example with placeholders and never commit the real .env file.",
                    "cis_benchmark": "CIS Docker Benchmark 4.10",
                    "owasp": "Docker Top 10 D09"
                })
                
    return findings

def run_all_env_rules(env_variables):
    """
    Aggregates all environment variable analyzer rules.
    """
    findings = []
    findings += check_env_keywords(env_variables)
    findings += check_env_entropy(env_variables)
    return findings
