try:
    import yaml
except ImportError:
    yaml = None

def parse_k8s_manifest(filepath):
    """
    Opens and parses Kubernetes YAML manifest files.
    Fully supports multi-document files (separated by ---).
    Returns a list of parsed document dictionaries.
    """
    parsed_docs = []
    
    if yaml is None:
        return [{"parse_error": "PyYAML is not installed. Run 'pip install pyyaml'."}]
        
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            # safe_load_all returns a generator of documents
            docs = yaml.safe_load_all(f)
            
            for doc in docs:
                # Handle empty documents correctly
                if doc is not None and isinstance(doc, dict):
                    parsed_docs.append(doc)
                    
    except Exception as e:
        if yaml and isinstance(e, yaml.YAMLError):
            return [{"parse_error": f"YAML Parsing Error: {str(e)}"}]
        return [{"parse_error": f"File Read Error: {str(e)}"}]
        
    return parsed_docs

def extract_pod_specs(parsed_docs):
    """
    Traverses parsed Kubernetes YAML documents and extracts the actual pod core specifications
    from high-level abstractions like Deployments, DaemonSets, and CronJobs.
    """
    extracted = []
    
    # Supported workload kinds
    supported_kinds = ["Pod", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob"]
    
    for doc in parsed_docs:
        if not isinstance(doc, dict) or "parse_error" in doc:
            continue
            
        kind = doc.get("kind")
        if not kind or kind not in supported_kinds:
            continue
            
        metadata = doc.get("metadata", {})
        if not isinstance(metadata, dict):
            metadata = {}
            
        name = metadata.get("name", "Unknown")
        spec = doc.get("spec", {})
        
        if not isinstance(spec, dict):
            continue
            
        pod_spec = {}
        
        # Navigate the Kubernetes API structural depths securely
        if kind == "Pod":
            pod_spec = spec
        elif kind in ["Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job"]:
            # Standard workload types encase the pod inside a template
            template = spec.get("template", {})
            if isinstance(template, dict):
                pod_spec = template.get("spec", {})
        elif kind == "CronJob":
            # CronJobs nest the pod spec two layers deep
            job_template = spec.get("jobTemplate", {})
            if isinstance(job_template, dict):
                inner_spec = job_template.get("spec", {})
                if isinstance(inner_spec, dict):
                    template = inner_spec.get("template", {})
                    if isinstance(template, dict):
                        pod_spec = template.get("spec", {})
                        
        if not isinstance(pod_spec, dict):
            pod_spec = {}
            
        containers = pod_spec.get("containers", [])
        if not isinstance(containers, list):
            containers = []
            
        extracted.append({
            "kind": kind,
            "name": name,
            "spec": pod_spec,
            "containers": containers
        })
        
    return extracted
