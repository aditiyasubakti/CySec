import json
import queue
import re
import socket
import ssl
import threading
import time
import tkinter as tk
import urllib.error
import urllib.parse
import urllib.request
from tkinter import messagebox, ttk

# ✅ Import dari payloads.py
from lib.payloads import (get_boolean_payloads, get_error_payloads,
                          get_error_signatures, get_fingerprint_payloads,
                          get_success_signatures, get_time_payloads,
                          get_union_payloads)


class SQLMapTool:
    """SQL Injection Testing Tool - Support GET, POST, Cookie, Header"""
    
    def __init__(self, parent):
        self.parent = parent
        self.is_running = False
        self.test_queue = queue.Queue()
        self.print_lock = threading.Lock()
        
        # ✅ Load payloads dari payloads.py
        self.error_signatures = get_error_signatures()
        self.success_signatures = get_success_signatures()
        
        self.build_ui()
    
    def build_ui(self):
        """Build SQLMap UI"""
        # Target URL & Method
        frame_url = tk.Frame(self.parent, bg="#000000")
        frame_url.pack(pady=10, fill=tk.X, padx=10)
        
        # Method Selection
        tk.Label(frame_url, text="Method:", bg="#000000", fg="#00ff00", 
                font=("Consolas", 10, "bold")).pack(side=tk.LEFT, padx=5)
        
        self.method_var = tk.StringVar(value="GET")
        self.opt_method = tk.OptionMenu(frame_url, self.method_var, "GET", "POST", "PUT", "DELETE")
        self.opt_method.config(width=8, bg="#1e1e1e", fg="#00ff00", 
                              highlightthickness=0, font=("Consolas", 10))
        self.opt_method.pack(side=tk.LEFT, padx=5)
        self.opt_method["menu"].config(bg="#1e1e1e", fg="#00ff00", 
                                      activebackground="#333333", activeforeground="#00ff00")
        
        # Target URL
        tk.Label(frame_url, text="URL:", bg="#000000", fg="#00ff00", 
                font=("Consolas", 10, "bold")).pack(side=tk.LEFT, padx=5)
        
        self.entry_url = tk.Entry(frame_url, bg="#0a0a0a", fg="#00ff00", 
                                 insertbackground="#00ff00", relief=tk.FLAT, 
                                 font=("Consolas", 10))
        self.entry_url.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, ipady=5)
        self.entry_url.insert(0, "http://localhost/agro/login.php")
        
        # Buttons
        self.btn_start = tk.Button(
            frame_url, text="Start SQLi Test", command=self.start_test,
            bg="#8b0000", fg="white", activebackground="#b22222",
            font=("Consolas", 10, "bold"), relief=tk.FLAT
        )
        self.btn_start.pack(side=tk.LEFT, padx=5, ipady=2)
        
        self.btn_stop = tk.Button(
            frame_url, text="Stop", command=self.stop_test, state=tk.DISABLED,
            bg="#333333", fg="white", activebackground="#555555", relief=tk.FLAT
        )
        self.btn_stop.pack(side=tk.LEFT, padx=5, ipady=2)
        
        # POST Data Panel
        frame_post = tk.LabelFrame(self.parent, text=" POST Data (Optional) ", 
                                  bg="#000000", fg="#00ff00", font=("Consolas", 10))
        frame_post.pack(pady=5, fill=tk.X, padx=10)
        
        tk.Label(frame_post, text="Data Format:", bg="#000000", fg="#00ff00", 
                font=("Consolas", 9)).pack(anchor="w", padx=5, pady=2)
        
        self.post_format_var = tk.StringVar(value="json")
        frame_format = tk.Frame(frame_post, bg="#000000")
        frame_format.pack(fill=tk.X, padx=5, pady=2)
        
        rb_form = tk.Radiobutton(frame_format, text="Form (application/x-www-form-urlencoded)", 
                                variable=self.post_format_var, value="form",
                                bg="#000000", fg="#00ff00", selectcolor="#0a0a0a", 
                                font=("Consolas", 9), activebackground="#000000", 
                                activeforeground="#00ff00")
        rb_form.pack(side=tk.LEFT, padx=3)
        
        rb_json = tk.Radiobutton(frame_format, text="JSON (application/json)", 
                                variable=self.post_format_var, value="json",
                                bg="#000000", fg="#00ff00", selectcolor="#0a0a0a", 
                                font=("Consolas", 9), activebackground="#000000", 
                                activeforeground="#00ff00")
        rb_json.pack(side=tk.LEFT, padx=3)
        
        tk.Label(frame_post, text="POST Data (key=value&key2=value2 atau JSON):", 
                bg="#000000", fg="#00ff00", font=("Consolas", 9)).pack(anchor="w", padx=5, pady=2)
        
        self.txt_post_data = tk.Text(frame_post, wrap=tk.WORD, height=4, 
                                    bg="#000000", fg="#00ff00", 
                                    insertbackground="#00ff00", 
                                    font=("Consolas", 10), relief=tk.FLAT)
        self.txt_post_data.pack(fill=tk.X, padx=5, pady=2)
        self.txt_post_data.insert(tk.END, '{"username": "admin", "password": "test123"}')
        
        # Cookie & Header Panel
        frame_headers = tk.LabelFrame(self.parent, text=" Headers & Cookies (Optional) ", 
                                     bg="#000000", fg="#00ff00", font=("Consolas", 10))
        frame_headers.pack(pady=5, fill=tk.X, padx=10)
        
        tk.Label(frame_headers, text="Cookies (key=value; key2=value2):", 
                bg="#000000", fg="#00ff00", font=("Consolas", 9)).pack(anchor="w", padx=5, pady=2)
        
        self.entry_cookies = tk.Entry(frame_headers, bg="#0a0a0a", fg="#00ff00", 
                                     insertbackground="#00ff00", relief=tk.FLAT, 
                                     font=("Consolas", 10))
        self.entry_cookies.pack(fill=tk.X, padx=5, pady=2)
        self.entry_cookies.insert(0, "session=abc123; user=admin")
        
        tk.Label(frame_headers, text="Custom Headers (Key: Value, satu per baris):", 
                bg="#000000", fg="#00ff00", font=("Consolas", 9)).pack(anchor="w", padx=5, pady=2)
        
        self.txt_headers = tk.Text(frame_headers, wrap=tk.WORD, height=3, 
                                  bg="#000000", fg="#00ff00", 
                                  insertbackground="#00ff00", 
                                  font=("Consolas", 10), relief=tk.FLAT)
        self.txt_headers.pack(fill=tk.X, padx=5, pady=2)
        self.txt_headers.insert(tk.END, "User-Agent: Mozilla/5.0\nReferer: http://localhost")
        
        # Configuration
        frame_config = tk.LabelFrame(self.parent, text=" SQLMap Configuration ", 
                                    bg="#000000", fg="#00ff00", font=("Consolas", 10))
        frame_config.pack(pady=5, fill=tk.X, padx=10)
        
        # Risk & Level
        frame_risk_level = tk.Frame(frame_config, bg="#000000")
        frame_risk_level.pack(fill=tk.X, padx=5, pady=5)
        
        tk.Label(frame_risk_level, text="Risk:", bg="#000000", fg="#00ff00", 
                font=("Consolas", 9, "bold")).pack(side=tk.LEFT, padx=5)
        
        self.risk_var = tk.StringVar(value="1")
        for i in range(1, 4):
            rb = tk.Radiobutton(frame_risk_level, text=str(i), variable=self.risk_var, 
                              value=str(i), bg="#000000", fg="#00ff00", 
                              selectcolor="#0a0a0a", font=("Consolas", 9),
                              activebackground="#000000", activeforeground="#00ff00")
            rb.pack(side=tk.LEFT, padx=3)
        
        tk.Label(frame_risk_level, text="Level:", bg="#000000", fg="#00ff00", 
                font=("Consolas", 9, "bold")).pack(side=tk.LEFT, padx=15)
        
        self.level_var = tk.StringVar(value="1")
        for i in range(1, 6):
            rb = tk.Radiobutton(frame_risk_level, text=str(i), variable=self.level_var, 
                              value=str(i), bg="#000000", fg="#00ff00", 
                              selectcolor="#0a0a0a", font=("Consolas", 9),
                              activebackground="#000000", activeforeground="#00ff00")
            rb.pack(side=tk.LEFT, padx=3)
        
        # Techniques
        frame_tech = tk.Frame(frame_config, bg="#000000")
        frame_tech.pack(fill=tk.X, padx=5, pady=5)
        
        tk.Label(frame_tech, text="Techniques:", bg="#000000", fg="#00ff00", 
                font=("Consolas", 9, "bold")).pack(side=tk.LEFT, padx=5)
        
        self.tech_boolean = tk.BooleanVar(value=True)
        self.tech_error = tk.BooleanVar(value=True)
        self.tech_time = tk.BooleanVar(value=True)
        self.tech_union = tk.BooleanVar(value=True)
        
        chk_bool = tk.Checkbutton(frame_tech, text="Boolean (B)", 
                                 variable=self.tech_boolean, bg="#000000", fg="#00ff00",
                                 selectcolor="#0a0a0a", font=("Consolas", 9))
        chk_bool.pack(side=tk.LEFT, padx=3)
        
        chk_error = tk.Checkbutton(frame_tech, text="Error (E)", 
                                  variable=self.tech_error, bg="#000000", fg="#00ff00",
                                  selectcolor="#0a0a0a", font=("Consolas", 9))
        chk_error.pack(side=tk.LEFT, padx=3)
        
        chk_time = tk.Checkbutton(frame_tech, text="Time (T)", 
                                 variable=self.tech_time, bg="#000000", fg="#00ff00",
                                 selectcolor="#0a0a0a", font=("Consolas", 9))
        chk_time.pack(side=tk.LEFT, padx=3)
        
        chk_union = tk.Checkbutton(frame_tech, text="UNION (U)", 
                                  variable=self.tech_union, bg="#000000", fg="#00ff00",
                                  selectcolor="#0a0a0a", font=("Consolas", 9))
        chk_union.pack(side=tk.LEFT, padx=3)
        
        # Results Notebook
        self.notebook_res = ttk.Notebook(self.parent)
        self.notebook_res.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        # Tab 1: Vulnerabilities
        self.tab_vuln = tk.Frame(self.notebook_res, bg="#000000")
        self.notebook_res.add(self.tab_vuln, text=" Vulnerabilities ")
        
        self.txt_vuln = tk.Text(self.tab_vuln, wrap=tk.WORD, bg="#000000", fg="#00ff00",
                               insertbackground="#00ff00", font=("Consolas", 10), relief=tk.FLAT)
        self.txt_vuln.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Tab 2: Raw Output
        self.tab_raw = tk.Frame(self.notebook_res, bg="#000000")
        self.notebook_res.add(self.tab_raw, text=" Raw Output ")
        
        self.txt_raw = tk.Text(self.tab_raw, wrap=tk.WORD, bg="#000000", fg="#00ff00",
                              insertbackground="#00ff00", font=("Consolas", 10), relief=tk.FLAT)
        self.txt_raw.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Tab 3: Database Info
        self.tab_db = tk.Frame(self.notebook_res, bg="#000000")
        self.notebook_res.add(self.tab_db, text=" Database Info ")
        
        self.txt_db = tk.Text(self.tab_db, wrap=tk.WORD, bg="#000000", fg="#00ff00",
                             insertbackground="#00ff00", font=("Consolas", 10), relief=tk.FLAT)
        self.txt_db.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Tab 4: Response Comparison (BARU)
        self.tab_compare = tk.Frame(self.notebook_res, bg="#000000")
        self.notebook_res.add(self.tab_compare, text=" Response Comparison ")
        
        self.txt_compare = tk.Text(self.tab_compare, wrap=tk.WORD, bg="#000000", fg="#00ff00",
                                  insertbackground="#00ff00", font=("Consolas", 10), relief=tk.FLAT)
        self.txt_compare.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Status
        self.lbl_status = tk.Label(self.parent, text="Status: Ready", 
                                  font=("Consolas", 10, "bold"), fg="#00ff00", bg="#000000")
        self.lbl_status.pack(anchor="w", padx=10, pady=5)
    
    def parse_url_params(self, url):
        """Parse URL parameters"""
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        result = {}
        for key, values in params.items():
            result[key] = values[0] if values else ""
        return result
    
    def parse_post_data(self, post_data, format_type):
        """Parse POST data berdasarkan format"""
        if not post_data.strip():
            return {}
        
        if format_type == "json":
            try:
                return json.loads(post_data)
            except:
                return {}
        else:  # form
            params = urllib.parse.parse_qs(post_data, keep_blank_values=True)
            result = {}
            for key, values in params.items():
                result[key] = values[0] if values else ""
            return result
    
    def parse_cookies(self, cookie_string):
        """Parse cookie string"""
        cookies = {}
        if not cookie_string.strip():
            return cookies
        
        for item in cookie_string.split(';'):
            if '=' in item:
                key, value = item.split('=', 1)
                cookies[key.strip()] = value.strip()
        return cookies
    
    def parse_custom_headers(self, header_text):
        """Parse custom headers"""
        headers = {}
        if not header_text.strip():
            return headers
        
        for line in header_text.strip().split('\n'):
            if ':' in line:
                key, value = line.split(':', 1)
                headers[key.strip()] = value.strip()
        return headers
    
    def build_test_request(self, url, method, post_data, format_type, param_name, payload, 
                          cookies, custom_headers):
        """Build request dengan payload yang di-inject"""
        parsed = urllib.parse.urlparse(url)
        
        # Prepare data
        data = None
        if method in ["POST", "PUT"] and post_data:
            if format_type == "json":
                data_dict = self.parse_post_data(post_data, "json")
                data_dict[param_name] = payload
                data = json.dumps(data_dict).encode('utf-8')
            else:
                params = self.parse_post_data(post_data, "form")
                params[param_name] = payload
                data = urllib.parse.urlencode(params).encode('utf-8')
        
        # Build URL dengan payload (untuk GET)
        test_url = url
        if method == "GET":
            params = self.parse_url_params(url)
            params[param_name] = payload
            query = urllib.parse.urlencode(params)
            test_url = urllib.parse.urlunparse((
                parsed.scheme, parsed.netloc, parsed.path,
                parsed.params, query, parsed.fragment
            ))
        
        # Prepare headers
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
        headers.update(custom_headers)
        
        if method in ["POST", "PUT"]:
            if format_type == "json":
                headers['Content-Type'] = 'application/json'
            else:
                headers['Content-Type'] = 'application/x-www-form-urlencoded'
        
        if cookies:
            cookie_str = '; '.join([f"{k}={v}" for k, v in cookies.items()])
            headers['Cookie'] = cookie_str
        
        return test_url, data, headers
    
    def send_request(self, url, method, data, headers, timeout=10):
        """Send HTTP request dan return response"""
        try:
            ssl_context = ssl._create_unverified_context()
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            
            with urllib.request.urlopen(req, context=ssl_context, timeout=timeout) as response:
                content = response.read().decode('utf-8', errors='ignore')
                status_code = response.getcode()
                return content, status_code, None
        except urllib.error.HTTPError as e:
            content = e.read().decode('utf-8', errors='ignore')
            return content, e.code, None
        except Exception as e:
            return "", 0, str(e)
    
    # ✅ PERBAIKAN UTAMA: Boolean-based dengan comparison
    def test_boolean_based(self, url, method, post_data, format_type, param_name, payload,
                          cookies, custom_headers):
        """Test boolean-based SQL injection dengan COMPARISON"""
        try:
            # 1. Send BASELINE request (input normal)
            baseline_url, baseline_data, baseline_headers = self.build_test_request(
                url, method, post_data, format_type, param_name, "normal_test_value_12345",
                cookies, custom_headers
            )
            baseline_content, baseline_status, baseline_error = self.send_request(
                baseline_url, method, baseline_data, baseline_headers
            )
            
            if baseline_error:
                return False, "", f"Baseline error: {baseline_error}"
            
            baseline_length = len(baseline_content)
            
            # 2. Send request dengan payload (TRUE condition)
            true_url, true_data, true_headers = self.build_test_request(
                url, method, post_data, format_type, param_name, payload,
                cookies, custom_headers
            )
            true_content, true_status, true_error = self.send_request(
                true_url, method, true_data, true_headers
            )
            
            if true_error:
                return False, "", f"True payload error: {true_error}"
            
            true_length = len(true_content)
            
            # 3. Send request dengan FALSE payload
            false_payload = "' AND '1'='2"  # Always false
            false_url, false_data, false_headers = self.build_test_request(
                url, method, post_data, format_type, param_name, false_payload,
                cookies, custom_headers
            )
            false_content, false_status, false_error = self.send_request(
                false_url, method, false_data, false_headers
            )
            
            if false_error:
                return False, "", f"False payload error: {false_error}"
            
            false_length = len(false_content)
            
            # 4. ANALYZE: Bandingkan 3 response
            # Vulnerable jika:
            # - Response TRUE berbeda signifikan dengan FALSE
            # - Response TRUE mirip dengan baseline (atau lebih "sukses")
            
            length_diff_true_false = abs(true_length - false_length)
            length_diff_baseline_true = abs(baseline_length - true_length)
            length_diff_baseline_false = abs(baseline_length - false_length)
            
            # Cek apakah ada SQL error di response
            sql_error_found = False
            error_type = None
            for sig in self.error_signatures:
                if sig.lower() in true_content.lower():
                    sql_error_found = True
                    error_type = sig
                    break
            
            # Decision logic
            is_vulnerable = False
            reason = ""
            
            # Case 1: SQL error muncul (error-based)
            if sql_error_found:
                is_vulnerable = True
                reason = f"SQL error detected: {error_type}"
            
            # Case 2: Response TRUE berbeda dengan FALSE signifikan
            elif length_diff_true_false > 50:
                is_vulnerable = True
                reason = f"Response length difference: TRUE={true_length} vs FALSE={false_length} (diff={length_diff_true_false})"
            
            # Case 3: Status code berbeda
            elif true_status != false_status:
                is_vulnerable = True
                reason = f"Status code different: TRUE={true_status} vs FALSE={false_status}"
            
            # Case 4: Content berbeda tapi tidak signifikan (mungkin false positive)
            elif true_content != false_content and length_diff_true_false > 20:
                # Cek apakah TRUE lebih mirip baseline
                if length_diff_baseline_true < length_diff_baseline_false:
                    is_vulnerable = True
                    reason = f"TRUE response similar to baseline (diff={length_diff_baseline_true})"
            
            # Log comparison untuk debugging
            comparison_log = f"""
=== BOOLEAN COMPARISON for '{param_name}' ===
Payload: {payload}
Baseline: {baseline_length} bytes, Status: {baseline_status}
TRUE:     {true_length} bytes, Status: {true_status}
FALSE:    {false_length} bytes, Status: {false_status}
Diff (T-F): {length_diff_true_false} bytes
Diff (B-T): {length_diff_baseline_true} bytes
Diff (B-F): {length_diff_baseline_false} bytes
Result: {'VULNERABLE' if is_vulnerable else 'NOT VULNERABLE'}
Reason: {reason}
"""
            
            self.log_compare(comparison_log)
            
            if is_vulnerable:
                return True, true_content, reason
            else:
                return False, true_content, "No significant difference detected"
            
        except Exception as e:
            return False, str(e), f"Exception: {str(e)}"
    
    def test_error_based(self, url, method, post_data, format_type, param_name, payload,
                        cookies, custom_headers):
        """Test error-based SQL injection"""
        try:
            test_url, data, headers = self.build_test_request(
                url, method, post_data, format_type, param_name, payload,
                cookies, custom_headers
            )
            
            content, status_code, error = self.send_request(test_url, method, data, headers)
            
            if error:
                return False, "", None
            
            # Cek error signatures
            for sig in self.error_signatures:
                if sig.lower() in content.lower():
                    return True, content, sig
            
            return False, content, None
            
        except Exception as e:
            return False, str(e), None
    
    def test_time_based(self, url, method, post_data, format_type, param_name, payload, delay,
                       cookies, custom_headers):
        """Test time-based SQL injection"""
        try:
            test_url, data, headers = self.build_test_request(
                url, method, post_data, format_type, param_name, payload,
                cookies, custom_headers
            )
            
            start_time = time.time()
            content, status_code, error = self.send_request(
                test_url, method, data, headers, timeout=delay + 5
            )
            elapsed = time.time() - start_time
            
            if error:
                return False, "", 0
            
            # Time-based: response time >= delay
            if elapsed >= delay:
                return True, content, elapsed
            
            return False, content, elapsed
            
        except Exception as e:
            return False, str(e), 0
    
    def test_union_based(self, url, method, post_data, format_type, param_name, payload,
                        cookies, custom_headers):
        """Test UNION-based SQL injection"""
        try:
            # 1. Baseline
            baseline_url, baseline_data, baseline_headers = self.build_test_request(
                url, method, post_data, format_type, param_name, "1",
                cookies, custom_headers
            )
            baseline_content, _, _ = self.send_request(baseline_url, method, baseline_data, baseline_headers)
            
            # 2. UNION payload
            test_url, data, headers = self.build_test_request(
                url, method, post_data, format_type, param_name, payload,
                cookies, custom_headers
            )
            content, status_code, error = self.send_request(test_url, method, data, headers)
            
            if error:
                return False, ""
            
            # UNION successful jika:
            # - Response berbeda signifikan dari baseline
            # - Tidak ada SQL error
            length_diff = abs(len(content) - len(baseline_content))
            
            has_sql_error = any(sig.lower() in content.lower() for sig in self.error_signatures)
            
            if length_diff > 100 and not has_sql_error:
                return True, content
            
            return False, content
            
        except Exception as e:
            return False, str(e)
    
    def run_test_worker(self, url, method, post_data, format_type, params, cookies, 
                       custom_headers, risk_level, level):
        """Worker thread untuk testing"""
        self.log_raw(f"[*] Starting SQL Injection Test")
        self.log_raw(f"[*] Target: {url}")
        self.log_raw(f"[*] Method: {method}")
        if method in ["POST", "PUT"]:
            self.log_raw(f"[*] POST Data: {post_data}")
            self.log_raw(f"[*] Format: {format_type}")
        self.log_raw(f"[*] Parameters: {', '.join(params.keys())}")
        self.log_raw(f"[*] Risk Level: {risk_level}")
        self.log_raw(f"[*] Level: {level}")
        if cookies:
            self.log_raw(f"[*] Cookies: {cookies}")
        self.log_raw("")
        
        vulnerabilities = []
        
        # Get payloads
        boolean_payloads = get_boolean_payloads(risk_level)
        error_payloads = get_error_payloads(risk_level)
        time_payloads = get_time_payloads(risk_level)
        union_payloads = get_union_payloads(risk_level)
        
        for param_name in params.keys():
            self.log_raw(f"\n[*] Testing parameter: {param_name}")
            self.log_raw(f"{'='*60}")
            
            # Test Boolean-based
            if self.tech_boolean.get():
                self.log_raw(f"  [*] Testing Boolean-based blind ({len(boolean_payloads)} payloads)...")
                for i, payload in enumerate(boolean_payloads, 1):
                    if not self.is_running:
                        break
                    
                    self.log_raw(f"    [{i}/{len(boolean_payloads)}] Testing: {payload[:50]}...")
                    
                    success, content, reason = self.test_boolean_based(
                        url, method, post_data, format_type, param_name, payload,
                        cookies, custom_headers
                    )
                    
                    if success:
                        vuln_info = {
                            'type': 'Boolean-based blind',
                            'parameter': param_name,
                            'payload': payload,
                            'method': method,
                            'reason': reason
                        }
                        vulnerabilities.append(vuln_info)
                        self.log_vuln(f"[+] VULNERABLE: {param_name} is vulnerable to Boolean-based blind SQL injection")
                        self.log_vuln(f"    Method: {method}")
                        self.log_vuln(f"    Payload: {payload}")
                        self.log_vuln(f"    Reason: {reason}")
                        self.log_vuln("")
                        break
                    else:
                        self.log_raw(f"      → {reason}")
            
            # Test Error-based
            if self.tech_error.get():
                self.log_raw(f"  [*] Testing Error-based ({len(error_payloads)} payloads)...")
                for i, payload in enumerate(error_payloads, 1):
                    if not self.is_running:
                        break
                    
                    self.log_raw(f"    [{i}/{len(error_payloads)}] Testing: {payload[:50]}...")
                    
                    success, content, error_sig = self.test_error_based(
                        url, method, post_data, format_type, param_name, payload,
                        cookies, custom_headers
                    )
                    
                    if success:
                        vuln_info = {
                            'type': 'Error-based',
                            'parameter': param_name,
                            'payload': payload,
                            'error': error_sig,
                            'method': method,
                        }
                        vulnerabilities.append(vuln_info)
                        self.log_vuln(f"[+] VULNERABLE: {param_name} is vulnerable to Error-based SQL injection")
                        self.log_vuln(f"    Method: {method}")
                        self.log_vuln(f"    Payload: {payload}")
                        self.log_vuln(f"    Error: {error_sig}")
                        self.log_vuln("")
                        break
                    else:
                        self.log_raw(f"      → No SQL error detected")
            
            # Test Time-based
            if self.tech_time.get():
                self.log_raw(f"  [*] Testing Time-based blind ({len(time_payloads)} payloads)...")
                for i, (payload, delay) in enumerate(time_payloads, 1):
                    if not self.is_running:
                        break
                    
                    self.log_raw(f"    [{i}/{len(time_payloads)}] Testing: {payload[:50]}... (delay={delay}s)")
                    
                    success, content, elapsed = self.test_time_based(
                        url, method, post_data, format_type, param_name, payload, delay,
                        cookies, custom_headers
                    )
                    
                    if success:
                        vuln_info = {
                            'type': 'Time-based blind',
                            'parameter': param_name,
                            'payload': payload,
                            'delay': elapsed,
                            'method': method,
                        }
                        vulnerabilities.append(vuln_info)
                        self.log_vuln(f"[+] VULNERABLE: {param_name} is vulnerable to Time-based blind SQL injection")
                        self.log_vuln(f"    Method: {method}")
                        self.log_vuln(f"    Payload: {payload}")
                        self.log_vuln(f"    Delay: {elapsed:.2f}s")
                        self.log_vuln("")
                        break
                    else:
                        self.log_raw(f"      → Response time: {elapsed:.2f}s (expected: {delay}s)")
            
            # Test UNION-based
            if self.tech_union.get() and int(level) >= 2:
                self.log_raw(f"  [*] Testing UNION-based ({len(union_payloads)} payloads)...")
                for i, payload in enumerate(union_payloads, 1):
                    if not self.is_running:
                        break
                    
                    self.log_raw(f"    [{i}/{len(union_payloads)}] Testing: {payload[:50]}...")
                    
                    success, content = self.test_union_based(
                        url, method, post_data, format_type, param_name, payload,
                        cookies, custom_headers
                    )
                    
                    if success:
                        vuln_info = {
                            'type': 'UNION query',
                            'parameter': param_name,
                            'payload': payload,
                            'method': method,
                        }
                        vulnerabilities.append(vuln_info)
                        self.log_vuln(f"[+] VULNERABLE: {param_name} is vulnerable to UNION query SQL injection")
                        self.log_vuln(f"    Method: {method}")
                        self.log_vuln(f"    Payload: {payload}")
                        self.log_vuln("")
                        break
                    else:
                        self.log_raw(f"      → No significant response difference")
        
        self.log_raw(f"\n{'='*60}")
        self.log_raw(f"[*] Test completed. Found {len(vulnerabilities)} vulnerabilities.")
        
        if vulnerabilities:
            self.log_db(f"[+] SQL Injection vulnerabilities found!")
            self.log_db(f"[+] Total: {len(vulnerabilities)}")
            for i, vuln in enumerate(vulnerabilities, 1):
                self.log_db(f"\n[{i}] Type: {vuln['type']}")
                self.log_db(f"    Method: {vuln['method']}")
                self.log_db(f"    Parameter: {vuln['parameter']}")
                self.log_db(f"    Payload: {vuln['payload']}")
                if 'error' in vuln:
                    self.log_db(f"    Error: {vuln['error']}")
                if 'delay' in vuln:
                    self.log_db(f"    Delay: {vuln['delay']:.2f}s")
                if 'reason' in vuln:
                    self.log_db(f"    Reason: {vuln['reason']}")
        else:
            self.log_db(f"[-] No SQL injection vulnerabilities found.")
            self.log_db(f"    Target appears to be protected (prepared statements/parameterized queries)")
        
        self.is_running = False
        self.parent.after(0, self.reset_buttons)
    
    def log_raw(self, text):
        """Log ke tab Raw Output"""
        def _log():
            self.txt_raw.insert(tk.END, text + "\n")
            self.txt_raw.see(tk.END)
        self.parent.after(0, _log)
    
    def log_vuln(self, text):
        """Log ke tab Vulnerabilities"""
        def _log():
            self.txt_vuln.insert(tk.END, text + "\n")
            self.txt_vuln.see(tk.END)
        self.parent.after(0, _log)
    
    def log_db(self, text):
        """Log ke tab Database Info"""
        def _log():
            self.txt_db.insert(tk.END, text + "\n")
            self.txt_db.see(tk.END)
        self.parent.after(0, _log)
    
    def log_compare(self, text):
        """Log ke tab Response Comparison"""
        def _log():
            self.txt_compare.insert(tk.END, text + "\n")
            self.txt_compare.see(tk.END)
        self.parent.after(0, _log)
    
    def start_test(self):
        """Start SQL injection test"""
        url = self.entry_url.get().strip()
        if not url:
            messagebox.showwarning("Peringatan", "URL wajib diisi!")
            return
        
        method = self.method_var.get()
        post_data = self.txt_post_data.get("1.0", tk.END).strip()
        format_type = self.post_format_var.get()
        cookie_string = self.entry_cookies.get().strip()
        header_text = self.txt_headers.get("1.0", tk.END).strip()
        
        # Parse parameters
        params = {}
        if method == "GET":
            params = self.parse_url_params(url)
        elif method in ["POST", "PUT"]:
            if post_data:
                params = self.parse_post_data(post_data, format_type)
            else:
                messagebox.showwarning("Peringatan", 
                                     "POST data wajib diisi untuk method POST/PUT!")
                return
        
        if not params:
            messagebox.showwarning("Peringatan", 
                                 "Tidak ada parameter ditemukan!\n"
                                 "GET: http://example.com/page.php?id=1\n"
                                 "POST: username=admin&password=test")
            return
        
        # Parse cookies and headers
        cookies = self.parse_cookies(cookie_string)
        custom_headers = self.parse_custom_headers(header_text)
        
        self.is_running = True
        self.btn_start.config(state=tk.DISABLED)
        self.btn_stop.config(state=tk.NORMAL)
        self.lbl_status.config(text="Status: Testing...", fg="#ffff00")
        
        # Clear previous results
        self.txt_vuln.delete("1.0", tk.END)
        self.txt_raw.delete("1.0", tk.END)
        self.txt_db.delete("1.0", tk.END)
        self.txt_compare.delete("1.0", tk.END)
        
        risk_level = int(self.risk_var.get())
        level = int(self.level_var.get())
        
        # Start test in thread
        t = threading.Thread(target=self.run_test_worker, 
                           args=(url, method, post_data, format_type, params, cookies,
                                custom_headers, risk_level, level))
        t.daemon = True
        t.start()
    
    def stop_test(self):
        """Stop SQL injection test"""
        self.is_running = False
        self.lbl_status.config(text="Status: Stopped", fg="#888888")
        self.reset_buttons()
    
    def reset_buttons(self):
        """Reset button states"""
        self.btn_start.config(state=tk.NORMAL)
        self.btn_stop.config(state=tk.DISABLED)
        self.lbl_status.config(text="Status: Ready", fg="#00ff00")


# Standalone test
if __name__ == "__main__":
    root = tk.Tk()
    root.title("SQLMap Tool - Standalone")
    root.geometry("1000x800")
    root.configure(bg="#000000")
    
    tool = SQLMapTool(root)
    
    root.mainloop()