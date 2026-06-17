# app.py - Web Vulnerability Scanner Main Application
from flask import Flask, render_template, request
import json
import os
import sys

# Add current directory to Python path
current_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, current_dir)

app = Flask(__name__)
@app.route('/')
def home():
    """Home page with scan form"""
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    """Handle scan request"""
    try:
        target_url = request.form.get('target_url', '').strip()
        if not target_url:
            return "Error: No URL provided"
        
        print(f"\n[INFO] Starting scan for: {target_url}")
        
        # Import scanner dynamically
        try:
            from scanner import WebVulnScanner
        except ImportError as e:
            return f"Error importing scanner: {e}"
        
        # Create scanner and run scan
        scanner = WebVulnScanner(target_url, max_depth=1)
        vulnerabilities = scanner.run_scan()
        
        print(f"[INFO] Scan completed. Found {len(vulnerabilities)} vulnerabilities")
        
        return render_template('results.html', 
                             target=target_url, 
                             results=vulnerabilities,
                             total_vulns=len(vulnerabilities))
        
    except Exception as e:
        error_msg = f"Scan error: {str(e)}"
        print(f"[ERROR] {error_msg}")
        return error_msg

@app.route('/results')
def show_results():
    """Display previous scan results"""
    try:
        report_file = os.path.join('reports', 'scans.json')
        if os.path.exists(report_file):
            with open(report_file, 'r') as f:
                data = json.load(f)
            return render_template('results.html',
                                 target=data.get('target', 'Unknown'),
                                 results=data.get('vulnerabilities', []),
                                 total_vulns=data.get('total_vulnerabilities', 0))
        else:
            return "No scan results found. Please run a scan first."
    except Exception as e:
        return f"Error loading results: {str(e)}"

if __name__ == '__main__':
    # Create required directories
    os.makedirs('templates', exist_ok=True)
    os.makedirs('reports', exist_ok=True)
    
    print("=" * 50)
    print("WEB VULNERABILITY SCANNER")
    print("=" * 50)
    print("Access the scanner at: http://localhost:5000")
    print("Press Ctrl+C to stop")
    print("=" * 50)
    
    app.run(debug=True, host='0.0.0.0', port=5000)