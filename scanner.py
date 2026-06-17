# scanner.py - Core vulnerability scanner
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import time
import json
import os
import re

class WebVulnScanner:
    def __init__(self, target_url, max_depth=1):
        self.target_url = target_url
        self.max_depth = max_depth
        self.visited_urls = set()
        self.forms_found = []
        self.vulnerabilities = []
        
        # Setup session
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive',
        })
        
        # Disable SSL warnings for testing
        requests.packages.urllib3.disable_warnings()
        
        # Parse base domain
        parsed = urlparse(target_url)
        self.base_url = f"{parsed.scheme}://{parsed.netloc}"
        self.base_domain = parsed.netloc
    
    def crawl_page(self, url, depth=0):
        """Crawl a single page and extract forms"""
        if depth > self.max_depth or url in self.visited_urls:
            return []
        
        self.visited_urls.add(url)
        print(f"  [CRAWL] {url}")
        
        try:
            # Fetch page
            response = self.session.get(url, timeout=10, verify=False)
            response.raise_for_status()
            
            # Parse HTML
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Find all forms
            forms = soup.find_all('form')
            for form in forms:
                self._extract_form(form, url)
            
            # Find links for further crawling
            links = []
            for link in soup.find_all('a', href=True):
                href = urljoin(url, link['href'])
                if self._is_same_domain(href) and href not in self.visited_urls:
                    links.append(href)
            
            # Be polite
            time.sleep(0.3)
            return links
            
        except Exception as e:
            print(f"  [ERROR] Failed to crawl {url}: {e}")
            return []
    
    def _extract_form(self, form, page_url):
        """Extract form details"""
        form_action = form.get('action', '')
        form_method = form.get('method', 'get').lower()
        
        # Build full URL for form action
        if form_action:
            form_url = urljoin(page_url, form_action)
        else:
            form_url = page_url
        
        form_data = {
            'url': form_url,
            'method': form_method,
            'action': form_url,
            'page_url': page_url,
            'inputs': []
        }
        
        # Extract input fields
        for input_tag in form.find_all(['input', 'textarea', 'select']):
            input_name = input_tag.get('name')
            if input_name:  # Only include fields with names
                input_type = input_tag.get('type', 'text')
                input_value = input_tag.get('value', '')
                
                form_data['inputs'].append({
                    'name': input_name,
                    'type': input_type,
                    'value': input_value
                })
        
        if form_data['inputs']:
            self.forms_found.append(form_data)
            print(f"    [FORM] Found form at {form_url} with {len(form_data['inputs'])} inputs")
    
    def _is_same_domain(self, url):
        """Check if URL is in same domain"""
        try:
            return urlparse(url).netloc == self.base_domain
        except:
            return False
    
    def start_crawl(self):
        """Start crawling from target URL"""
        print(f"[INFO] Starting crawl from {self.target_url}")
        urls_to_crawl = [self.target_url]
        
        while urls_to_crawl:
            current_url = urls_to_crawl.pop(0)
            new_urls = self.crawl_page(current_url, len(self.visited_urls))
            urls_to_crawl.extend(new_urls[:3])  # Limit to 3 new URLs per page
        
        print(f"[INFO] Crawl completed. Found {len(self.forms_found)} forms")
    
    def test_xss(self, form):
        """Test for Cross-Site Scripting vulnerabilities"""
        xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "'><script>alert('XSS')</script>",
            "\"><script>alert('XSS')</script>"
        ]
        
        for payload in xss_payloads:
            for input_field in form['inputs']:
                if input_field['type'] not in ['hidden', 'submit', 'button']:
                    # Prepare test data
                    test_data = {}
                    for inp in form['inputs']:
                        if inp['name'] == input_field['name']:
                            test_data[inp['name']] = payload
                        else:
                            test_data[inp['name']] = inp['value'] or 'test'
                    
                    try:
                        # Send request
                        if form['method'] == 'post':
                            response = self.session.post(form['action'], 
                                                        data=test_data, 
                                                        timeout=10, 
                                                        verify=False)
                        else:
                            response = self.session.get(form['action'], 
                                                       params=test_data, 
                                                       timeout=10, 
                                                       verify=False)
                        
                        # Check if payload is reflected
                        if payload in response.text:
                            vuln = {
                                'type': 'XSS',
                                'url': form['action'],
                                'parameter': input_field['name'],
                                'payload': payload,
                                'response_snippet': response.text[:300],
                                'severity': 'High',
                                'timestamp': time.strftime('%Y-%m-%d %H:%M:%S')
                            }
                            self.vulnerabilities.append(vuln)
                            print(f"    [XSS] Found in parameter: {input_field['name']}")
                            return True
                            
                    except Exception as e:
                        continue
        
        return False
    
    def test_sqli(self, form):
        """Test for SQL Injection vulnerabilities"""
        sqli_payloads = [
            "' OR '1'='1",
            "' OR 1=1 --",
            "1' OR '1'='1' --",
            "' UNION SELECT NULL--",
            "' AND 1=1 --",
            "' AND 1=2 --"
        ]
        
        for payload in sqli_payloads:
            for input_field in form['inputs']:
                if input_field['type'] not in ['hidden', 'submit', 'button']:
                    # Prepare test data
                    test_data = {}
                    for inp in form['inputs']:
                        if inp['name'] == input_field['name']:
                            test_data[inp['name']] = payload
                        else:
                            test_data[inp['name']] = inp['value'] or 'test'
                    
                    try:
                        # Time-based detection
                        start_time = time.time()
                        
                        if form['method'] == 'post':
                            response = self.session.post(form['action'], 
                                                        data=test_data, 
                                                        timeout=15, 
                                                        verify=False)
                        else:
                            response = self.session.get(form['action'], 
                                                       params=test_data, 
                                                       timeout=15, 
                                                       verify=False)
                        
                        response_time = time.time() - start_time
                        
                        # Check for SQL errors
                        sql_error_patterns = [
                            r'sql syntax.*mysql',
                            r'warning.*mysql',
                            r'unclosed quotation',
                            r'postgresql.*error',
                            r'ora-[0-9]+',
                            r'microsoft.*odbc',
                            r'incorrect syntax'
                        ]
                        
                        has_sql_error = False
                        for pattern in sql_error_patterns:
                            if re.search(pattern, response.text, re.IGNORECASE):
                                has_sql_error = True
                                break
                        
                        # Check for time delay (time-based SQLi)
                        has_time_delay = response_time > 5.0
                        
                        if has_sql_error or has_time_delay:
                            vuln = {
                                'type': 'SQLi',
                                'url': form['action'],
                                'parameter': input_field['name'],
                                'payload': payload,
                                'response_snippet': response.text[:300],
                                'severity': 'Critical',
                                'timestamp': time.strftime('%Y-%m-%d %H:%M:%S')
                            }
                            self.vulnerabilities.append(vuln)
                            print(f"    [SQLi] Found in parameter: {input_field['name']}")
                            return True
                            
                    except Exception:
                        continue
        
        return False
    
    def run_scan(self):
        """Run complete vulnerability scan"""
        print(f"\n{'='*60}")
        print(f"STARTING VULNERABILITY SCAN")
        print(f"Target: {self.target_url}")
        print(f"{'='*60}")
        
        # Step 1: Crawl website
        self.start_crawl()
        
        if not self.forms_found:
            print("[INFO] No forms found to test")
            return []
        
        # Step 2: Test each form
        print(f"\n[INFO] Testing {len(self.forms_found)} forms for vulnerabilities...")
        
        for i, form in enumerate(self.forms_found):
            print(f"\n  Testing form {i+1}/{len(self.forms_found)}:")
            print(f"    URL: {form['action']}")
            print(f"    Method: {form['method'].upper()}")
            print(f"    Inputs: {len(form['inputs'])}")
            
            # Test for XSS
            self.test_xss(form)
            
            # Test for SQLi
            self.test_sqli(form)
            
            # Be polite between tests
            time.sleep(1)
        
        # Save results
        self._save_results()
        
        print(f"\n{'='*60}")
        print(f"SCAN COMPLETED")
        print(f"Vulnerabilities found: {len(self.vulnerabilities)}")
        print(f"{'='*60}")
        
        return self.vulnerabilities
    
    def _save_results(self):
        """Save scan results to JSON file"""
        report = {
            'target': self.target_url,
            'scan_time': time.strftime('%Y-%m-%d %H:%M:%S'),
            'total_vulnerabilities': len(self.vulnerabilities),
            'forms_found': len(self.forms_found),
            'pages_crawled': len(self.visited_urls),
            'vulnerabilities': self.vulnerabilities
        }
        
        os.makedirs('reports', exist_ok=True)
        report_file = os.path.join('reports', 'scans.json')
        
        with open(report_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        print(f"[INFO] Results saved to: {report_file}")