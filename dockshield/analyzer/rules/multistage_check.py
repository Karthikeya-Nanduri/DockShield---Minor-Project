def get_stage_map(parsed_lines):
    """
    Scans all parsed lines to assign each line to a specific build stage.
    Returns a dictionary mapping line_number to the stage_name.
    """
    stage_map = {}
    stage_counter = 0
    current_stage = "stage_0"
    has_seen_first_from = False
    
    for line_number, instruction, full_line in parsed_lines:
        if instruction == "FROM":
            if has_seen_first_from:
                stage_counter += 1
            has_seen_first_from = True
            
            # Extract stage name from "AS <stagename>"
            tokens = full_line.split()
            stage_name = None
            for i, token in enumerate(tokens):
                if token.upper() == "AS" and i + 1 < len(tokens):
                    stage_name = tokens[i + 1]
                    break
            
            if not stage_name:
                stage_name = f"stage_{stage_counter}"
                
            current_stage = stage_name
            
        stage_map[line_number] = current_stage
        
    return stage_map

def is_final_stage_line(line_number, stage_map):
    """
    Returns True if the line belongs to the last defined stage, False otherwise.
    """
    if not stage_map:
        return True
        
    last_line = max(stage_map.keys())
    final_stage_name = stage_map[last_line]
    return stage_map.get(line_number) == final_stage_name

def enrich_findings_with_stage(findings, stage_map):
    """
    Enriches existing findings with stage contextual logic.
    Downgrades severity for findings that only happen in intermediate build stages.
    """
    for finding in findings:
        line_num = finding.get("line")
        if line_num is not None:
            stage_name = stage_map.get(line_num, "stage_0")
            is_final = is_final_stage_line(line_num, stage_map)
            
            finding["stage"] = stage_name
            finding["is_final_stage"] = is_final
            
            if not is_final:
                finding["description"] += " Note: This finding is in a builder stage. If secrets do not propagate to the final stage, risk is reduced."
                
                # Downgrade HIGH to MEDIUM when not in final stage
                if finding.get("severity") == "HIGH":
                    finding["severity"] = "MEDIUM"
                    
    return findings
