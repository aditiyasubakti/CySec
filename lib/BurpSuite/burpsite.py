"""
Burp Suite Style HTTP Client
Advanced HTTP Requester dengan syntax highlighting
"""

import json
import re
import ssl
import threading
import tkinter as tk
import urllib.error
import urllib.parse
import urllib.request
from tkinter import messagebox, ttk


class BurpSuiteClient:
    """Burp Suite Style HTTP Client"""
    
    def __init__(self, parent):
        self.parent = parent
        self.is_http_running = False
        
        self.build_ui()
        
        # Setup syntax highlighting
        for txt in [self.txt_headers, self.txt_body, self.txt_response, self.txt_res_headers]:
            txt.tag_config("json_key", foreground="#00ffff")
            txt.tag_config("json_string", foreground="#ffff00")
            txt.tag_config("json_number", foreground="#ff00ff")
            txt.tag_config("json_boolean", foreground="#ff4500")
            txt.tag_config("header_key", foreground="#00ffff")
        
        # Initial highlighting
        self.highlight_headers(self.txt_headers)
        self.highlight_content(self.txt_body)
    
    def build_ui(self):
        """Build Burp Suite UI"""
        # URL & Method Bar
        frame_url = tk.Frame(self.parent, bg="#000000")
        frame_url.pack(pady=10, fill=tk.X, padx=10)

        self.method_var = tk.StringVar(value="GET")
        self.opt_method = tk.OptionMenu(
            frame_url, self.method_var, "GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD"
        )
        self.opt_method.config(width=8, bg="#1e1e1e", fg="#00ff00", 
                              highlightthickness=0, font=("Consolas", 10))
        self.opt_method.pack(side=tk.LEFT, padx=5)
        self.opt_method["menu"].config(bg="#1e1e1e", fg="#00ff00", 
                                      activebackground="#333333", activeforeground="#00ff00")

        self.entry_url = tk.Entry(frame_url, bg="#0a0a0a", fg="#00ff00", 
                                 insertbackground="#00ff00", relief=tk.FLAT, 
                                 font=("Consolas", 10))
        self.entry_url.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, ipady=5)
        self.entry_url.insert(0, "https://httpbin.org")

        self.btn_http_run = tk.Button(
            frame_url, text="Send Request", command=self.start_http_request,
            bg="#8b0000", fg="white", activebackground="#b22222", activeforeground="white",
            font=("Consolas", 10, "bold"), relief=tk.FLAT,
        )
        self.btn_http_run.pack(side=tk.LEFT, padx=5, ipady=2)

        self.btn_http_cancel = tk.Button(
            frame_url, text="Cancel", command=self.cancel_http_request,
            state=tk.DISABLED, bg="#333333", fg="white", activebackground="#555555",
            activeforeground="white", relief=tk.FLAT,
        )
        self.btn_http_cancel.pack(side=tk.LEFT, padx=5, ipady=2)

        # Request Notebook
        notebook_req = ttk.Notebook(self.parent)
        notebook_req.pack(fill=tk.BOTH, padx=10, pady=5)

        # Tab 1: Headers
        self.tab_h = tk.Frame(notebook_req, bg="#000000")
        notebook_req.add(self.tab_h, text=" Headers ")
        self.txt_headers = tk.Text(self.tab_h, wrap=tk.WORD, height=6, 
                                  bg="#000000", fg="#00ff00", insertbackground="#00ff00", 
                                  font=("Consolas", 10), relief=tk.FLAT)
        self.txt_headers.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        self.txt_headers.insert(
            tk.END,
            "User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0\nAccept: */*\nCookie: session=cyber_test_token_123",
        )
        self.txt_headers.bind("<KeyRelease>", lambda e: self.highlight_headers(self.txt_headers))

        # Tab 2: Body Data
        self.tab_b = tk.Frame(notebook_req, bg="#000000")
        notebook_req.add(self.tab_b, text=" Body Data ")
        self.txt_body = tk.Text(self.tab_b, wrap=tk.WORD, height=15, 
                               bg="#000000", fg="#00ff00", insertbackground="#00ff00", 
                               font=("Consolas", 10), relief=tk.FLAT)
        self.txt_body.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        self.txt_body.insert(tk.END, '{"admin": true, "attack": "sqli\' OR \'1\'=\'1"}')
        self.txt_body.bind("<KeyRelease>", lambda e: self.highlight_content(self.txt_body))

        # Tab 3: Proxy & Security
        self.tab_o = tk.Frame(notebook_req, bg="#000000")
        notebook_req.add(self.tab_o, text=" Proxy & Security ")
        self.ssl_verify_var = tk.BooleanVar(value=False)
        chk_ssl = tk.Checkbutton(
            self.tab_o, text="Bypass SSL Certificate Verification",
            variable=self.ssl_verify_var, bg="#000000", fg="#00ff00", 
            selectcolor="#0a0a0a", font=("Consolas", 9)
        )
        chk_ssl.pack(anchor="w", padx=10, pady=10)

        frame_proxy = tk.Frame(self.tab_o, bg="#000000")
        frame_proxy.pack(anchor="w", padx=10, pady=5, fill=tk.X)
        self.proxy_var = tk.BooleanVar(value=False)
        chk_proxy = tk.Checkbutton(frame_proxy, text="Gunakan HTTP Proxy:", 
                                  variable=self.proxy_var, bg="#000000", fg="#00ff00", 
                                  selectcolor="#0a0a0a", font=("Consolas", 9))
        chk_proxy.pack(side=tk.LEFT)
        self.entry_proxy = tk.Entry(frame_proxy, width=25, bg="#0a0a0a", fg="#00ff00", 
                                   insertbackground="#00ff00", font=("Consolas", 10))
        self.entry_proxy.pack(side=tk.LEFT, padx=5, ipady=3)
        self.entry_proxy.insert(0, "127.0.0.1:8080")

        # Status Label
        self.lbl_http_status = tk.Label(
            self.parent, text="Status Code: -", font=("Consolas", 11, "bold"), 
            fg="#00ff00", bg="#000000"
        )
        self.lbl_http_status.pack(anchor="w", padx=10, pady=5)

        # Response Notebook
        notebook_res = ttk.Notebook(self.parent)
        notebook_res.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        # Tab 1: Response Body
        self.tab_res_b = tk.Frame(notebook_res, bg="#000000")
        notebook_res.add(self.tab_res_b, text=" Response Body ")
        self.txt_response = tk.Text(self.tab_res_b, wrap=tk.WORD, 
                                   bg="#000000", fg="#00ff00", insertbackground="#00ff00", 
                                   font=("Consolas", 10), relief=tk.FLAT)
        self.txt_response.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # Tab 2: Response Headers
        self.tab_res_h = tk.Frame(notebook_res, bg="#000000")
        notebook_res.add(self.tab_res_h, text=" Response Headers ")
        self.txt_res_headers = tk.Text(self.tab_res_h, wrap=tk.WORD, 
                                      bg="#000000", fg="#00ff00", insertbackground="#00ff00", 
                                      font=("Consolas", 10), relief=tk.FLAT)
        self.txt_res_headers.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

    # =========================================================================
    # SYNTAX HIGHLIGHTING
    # =========================================================================
    def highlight_json(self, text_widget):
        """Highlight JSON syntax"""
        for tag in ["json_key", "json_string", "json_number", "json_boolean"]:
            text_widget.tag_remove(tag, "1.0", tk.END)
        
        lines = text_widget.get("1.0", tk.END).split('\n')
        for i, line in enumerate(lines, start=1):
            # Highlight keys
            key_match = re.match(r'^(\s*)"((?:[^"\\]|\\.)*)"(\s*):', line)
            if key_match:
                start = len(key_match.group(1))
                end = start + len(f'"{key_match.group(2)}"')
                text_widget.tag_add("json_key", f"{i}.{start}", f"{i}.{end}")
            
            # Highlight string values
            val_match = re.search(r':\s*"((?:[^"\\]|\\.)*)"', line)
            if val_match:
                val_str = f'"{val_match.group(1)}"'
                start_idx = line.find(val_str, line.find(':'))
                if start_idx != -1:
                    text_widget.tag_add("json_string", f"{i}.{start_idx}", f"{i}.{start_idx+len(val_str)}")
            
            # Highlight numbers
            num_match = re.search(r':\s*(-?\d+\.?\d*)', line)
            if num_match:
                val_str = num_match.group(1)
                start_idx = line.find(val_str, line.find(':'))
                if start_idx != -1:
                    text_widget.tag_add("json_number", f"{i}.{start_idx}", f"{i}.{start_idx+len(val_str)}")
            
            # Highlight booleans
            bool_match = re.search(r':\s*(true|false|null)', line)
            if bool_match:
                val_str = bool_match.group(1)
                start_idx = line.find(val_str, line.find(':'))
                if start_idx != -1:
                    text_widget.tag_add("json_boolean", f"{i}.{start_idx}", f"{i}.{start_idx+len(val_str)}")

    def highlight_headers(self, text_widget):
        """Highlight HTTP headers"""
        text_widget.tag_remove("header_key", "1.0", tk.END)
        lines = text_widget.get("1.0", tk.END).split('\n')
        for i, line in enumerate(lines, start=1):
            header_match = re.match(r'^([A-Za-z0-9\-]+):', line)
            if header_match:
                text_widget.tag_add("header_key", f"{i}.0", f"{i}.{len(header_match.group(1))}")

    def highlight_content(self, text_widget):
        """Highlight content based on type"""
        content = text_widget.get("1.0", tk.END).strip()
        if content.startswith("{") or content.startswith("["):
            self.highlight_json(text_widget)

    # =========================================================================
    # HTTP REQUEST LOGIC
    # =========================================================================
    def start_http_request(self):
        """Start HTTP request"""
        url = self.entry_url.get().strip()
        if not url:
            messagebox.showwarning("Peringatan", "URL wajib diisi!")
            return

        self.is_http_running = True
        self.btn_http_run.config(state=tk.DISABLED)
        self.btn_http_cancel.config(state=tk.NORMAL)
        self.lbl_http_status.config(text="Status Code: Sending Request...", fg="#ffff00")
        self.txt_response.delete("1.0", tk.END)
        self.txt_res_headers.delete("1.0", tk.END)

        method = self.method_var.get()
        raw_headers = self.txt_headers.get("1.0", tk.END).strip()
        body_data = self.txt_body.get("1.0", tk.END).strip()

        t = threading.Thread(
            target=self.execute_cyber_request, args=(url, method, raw_headers, body_data)
        )
        t.daemon = True
        t.start()

    def execute_cyber_request(self, url, method, raw_headers, body_data):
        """Execute HTTP request"""
        try:
            # Parse headers
            headers = {}
            for line in raw_headers.split("\n"):
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip()] = v.strip()

            # Prepare body
            data_bytes = None
            if method in ["POST", "PUT", "DELETE"] and body_data:
                data_bytes = body_data.encode("utf-8", errors="ignore")
                if "Content-Type" not in headers:
                    headers["Content-Type"] = "application/json"

            # SSL context
            ssl_context = ssl._create_unverified_context()
            if self.ssl_verify_var.get():
                ssl_context = ssl.create_default_context()

            # Build opener
            opener = urllib.request.build_opener()
            if self.proxy_var.get():
                proxy_addr = self.entry_proxy.get().strip()
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({"http": proxy_addr, "https": proxy_addr})
                )

            if ssl_context:
                opener.add_handler(urllib.request.HTTPSHandler(context=ssl_context))

            urllib.request.install_opener(opener)
            req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)

            # Execute request
            with urllib.request.urlopen(req) as response:
                if not self.is_http_running:
                    return
                status_code = response.getcode()
                res_headers = response.info()
                response_text = response.read().decode("utf-8", errors="ignore")

                # Format JSON if applicable
                if "application/json" in res_headers.get("Content-Type", ""):
                    try:
                        response_text = json.dumps(json.loads(response_text), indent=4)
                    except:
                        pass

                self.update_http_gui(status_code, str(res_headers), response_text)
        
        except urllib.error.HTTPError as e:
            if self.is_http_running:
                self.update_http_gui(
                    e.code, str(e.headers), e.read().decode("utf-8", errors="ignore")
                )
        except Exception as e:
            if self.is_http_running:
                self.lbl_http_status.config(text="Status Code: Error", fg="#ff0000")
                self.txt_response.insert(tk.END, f"Error:\n{str(e)}")
        finally:
            self.reset_http_buttons()

    def cancel_http_request(self):
        """Cancel HTTP request"""
        self.is_http_running = False
        self.lbl_http_status.config(text="Status Code: Cancelled", fg="#888888")
        self.reset_http_buttons()

    def update_http_gui(self, status, headers_text, body_text):
        """Update GUI with response"""
        color = "#00ff00" if 200 <= status < 300 else ("#00ffff" if 300 <= status < 400 else "#ff0000")
        self.lbl_http_status.config(text=f"Status Code: {status}", fg=color)
        self.txt_res_headers.delete("1.0", tk.END)
        self.txt_response.delete("1.0", tk.END)
        self.txt_res_headers.insert(tk.END, headers_text)
        self.txt_response.insert(tk.END, body_text)
        self.highlight_headers(self.txt_res_headers)
        self.highlight_content(self.txt_response)

    def reset_http_buttons(self):
        """Reset button states"""
        self.is_http_running = False
        self.btn_http_run.config(state=tk.NORMAL)
        self.btn_http_cancel.config(state=tk.DISABLED)


# Standalone test
if __name__ == "__main__":
    root = tk.Tk()
    root.title("Burp Suite Client - Standalone")
    root.geometry("1000x750")
    root.configure(bg="#000000")
    
    client = BurpSuiteClient(root)
    
    root.mainloop()