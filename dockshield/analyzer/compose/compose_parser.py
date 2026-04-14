try:
    import yaml
except ImportError:
    yaml = None

def parse_compose_file(filepath):
    """
    Reads and safely parses a docker-compose.yml file.
    Always returns a structured dictionary, even on failure.
    """
    result = {
        "raw": {},
        "services": {},
        "filepath": filepath,
        "parse_error": None
    }
    
    if yaml is None:
        return {
            "raw": {}, "services": {}, "filepath": filepath,
            "parse_error": "PyYAML is not installed. Run 'pip install pyyaml' to scan Compose files."
        }
        
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            raw_data = yaml.safe_load(f)
            
            # Empty files parse as None; handle gracefully
            if raw_data is None:
                raw_data = {}
                
            result["raw"] = raw_data
            
            # Safely extract the services dictionary if it exists
            if isinstance(raw_data, dict):
                services_block = raw_data.get("services")
                if isinstance(services_block, dict):
                    result["services"] = services_block
                    
    except Exception as e:
        if yaml and isinstance(e, yaml.YAMLError):
            result["parse_error"] = f"YAML Parsing Error: {str(e)}"
        else:
            result["parse_error"] = f"File Read Error: {str(e)}"
        
    return result

def get_service_names(parsed_compose):
    """
    Extracts and returns a list of all defined service names from a parsed compose dictionary.
    Returns an empty list if no services exist or parsing failed.
    """
    services = parsed_compose.get("services")
    
    if isinstance(services, dict):
        return list(services.keys())
        
    return []
