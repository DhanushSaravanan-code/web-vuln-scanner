import re
import time

def detect_xss(response_text, payload):
    """Detect XSS reflections using regex patterns"""
    # Normalize payload for detection
    payload_lower = payload.lower().replace("'", "").replace('"', "")
    
    # Common XSS reflection patterns
    xss_patterns = [
        rf'{re.escape(payload)}',
        rf'{re.escape(payload_lower)}',
        r'script[^a-zA-Z0-9]+alert',
        r'on\w+[\s=]*["\']?alert',
        r'javascript\s*:',
    ]
    
    for pattern in xss_patterns:
        if re.search(pattern, response_text, re.IGNORECASE):
            return True
    return False

def detect_sqli(response_text, payload, response_time):
    """Detect SQLi via error messages, time delays, or structure changes"""
    sqli_errors = [
        r'mysql_fetch',
        r'ORA-\d+',
        r'sql syntax',
        r'PostgreSQL',
        r'Warning.*mysql',
        r'Invalid query',
        r'unclosed quotation',
        r'syntax error',
    ]
    
    # Check for SQL errors
    for error in sqli_errors:
        if re.search(error, response_text, re.IGNORECASE):
            return True
    
    # Time-based detection (response > 4 seconds)
    if response_time > 4.0:
        return True
        
    return False

def detect_csrf(response, form):
    """Detect CSRF by checking for missing tokens"""
    # Check response headers for CSRF-related headers
    csrf_headers = ['X-CSRF-TOKEN', 'CSRF-TOKEN']
    for header in csrf_headers:
        if header.lower() in response.headers:
            return False
    
    # Check if form had CSRF token input (name containing csrf)
    for input_field in form['inputs']:
        if 'csrf' in input_field['name'].lower():
            return False
    
    return True