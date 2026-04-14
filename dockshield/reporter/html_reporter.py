import os

try:
    import jinja2
except ImportError:
    jinja2 = None

def generate_html_report(report, output_path="output/dockshield_report.html"):
    """
    Renders the aggregated security dictionaries into a premium HTML visual report.
    Safely bypasses operations without crashing if Jinja2 is unavailable or template goes missing.
    """
    if jinja2 is None:
        import sys
        print("[WARNING] 'jinja2' library is not installed. Skipping HTML generation.", file=sys.stderr)
        return

    try:
        # Resolve dynamic paths securely relative to this exact file
        script_dir = os.path.dirname(os.path.abspath(__file__))
        template_dir = os.path.join(script_dir, "..", "templates")
        
        # Configure Jinja2 environment and mount the secure file loader
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(template_dir))
        
        # Load the newly constructed visual template
        template = env.get_template("report_template.html")
        
        # Bind the localized JSON arrays back into the HTML logic layer
        rendered_html = template.render(report=report)
        
        # Guard output directory paths and physically generate the report
        out_dir = os.path.dirname(output_path)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
            
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(rendered_html)
            
        print(f"[INFO] HTML report saved to: {output_path}")
        
    except jinja2.exceptions.TemplateNotFound:
        print("[WARNING] report_template.html not found in templates directory. Skipping HTML generation cleanly.", file=sys.stderr)
    except Exception as e:
        print(f"[WARNING] Skipping HTML generation due to critical error: {str(e)}", file=sys.stderr)
