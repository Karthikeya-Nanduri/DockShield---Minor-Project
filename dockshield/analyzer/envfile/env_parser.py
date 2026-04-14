import os

def parse_env_file(filepath):
    """
    Reads a .env file line by line, handling comments, whitespace, and quoted values.
    Returns a list of structured dictionaries for security analysis.
    """
    results = []
    
    if not os.path.exists(filepath):
        return results
        
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            for line_number, raw_line in enumerate(f, start=1):
                clean_line = raw_line.strip()
                
                # Skip blank lines and lines starting with a comment
                if not clean_line or clean_line.startswith("#"):
                    continue
                    
                # A valid environment variable must contain an '=' sign
                if "=" not in clean_line:
                    continue
                    
                # Split exactly on the first '=' to allow empty values and '=' in values
                key, val = clean_line.split("=", 1)
                
                key = key.strip()
                val = val.strip()
                
                # Strip encapsulating quotes if present
                if len(val) >= 2 and ((val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'"))):
                    val = val[1:-1]
                    
                results.append({
                    "line_number": line_number,
                    "key": key,
                    "value": val,
                    "raw_line": raw_line.rstrip("\n") 
                })
    except Exception as e:
        # Fails gracefully per requirements
        pass
        
    return results

def get_env_variables(filepath):
    """
    Robustly fetches environment variables from a file.
    Always returns a list (empty if the file errors out).
    """
    try:
        return parse_env_file(filepath)
    except Exception:
        return []
