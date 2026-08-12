import http.client
import json
import os
import re
import ssl
import threading
import tkinter as tk
import urllib.error
import urllib.parse
import urllib.request
from tkinter import filedialog, messagebox, ttk


class CyberHTTPToolApp:

    def __init__(self, root):
        self.root = root
        self.root.title("Cyber Security")
        self.root.geometry("950x750")
        self.root.configure(bg="#000000")
        
        # Path file konfigurasi icon
        self.config_file = "cyber_tool_config.json"
        self.current_icon_path = None
        
        # Load dan apply icon dari config
        self.load_icon_config()
        
        # Terapkan tema gelap global
        self.apply_dark_theme()
        
        self.is_running = False
        self.thread = None

        self.create_widgets()
        
        # Terapkan highlighting awal untuk teks default
        self.highlight_headers(self.txt_headers)
        self.highlight_content(self.txt_body)

    def load_icon_config(self):
        """Load icon path dari file konfigurasi"""
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    config = json.load(f)
                    icon_path = config.get('icon_path')
                    if icon_path and os.path.exists(icon_path):
                        self.apply_icon(icon_path)
                        self.current_icon_path = icon_path
        except Exception as e:
            print(f"Error loading icon config: {e}")

    def save_icon_config(self, icon_path):
        """Simpan icon path ke file konfigurasi"""
        try:
            config = {}
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    config = json.load(f)
            
            config['icon_path'] = icon_path
            
            with open(self.config_file, 'w') as f:
                json.dump(config, f, indent=2)
        except Exception as e:
            print(f"Error saving icon config: {e}")

    def apply_icon(self, icon_path):
        """Apply icon ke window berdasarkan format file"""
        try:
            ext = os.path.splitext(icon_path)[1].lower()
            
            if ext == '.ico':
                # Format ICO untuk Windows
                self.root.iconbitmap(icon_path)
            elif ext in ['.png', '.gif', '.ppm']:
                # Format PNG/GIF untuk Linux/Mac
                icon = tk.PhotoImage(file=icon_path)
                self.root.iconphoto(True, icon)
                # Simpan reference agar tidak di-garbage collected
                self._icon_ref = icon
            else:
                messagebox.showwarning(
                    "Format Tidak Didukung", 
                    f"Format {ext} tidak didukung.\nGunakan .ico, .png, atau .gif"
                )
                return False
                
            return True
        except Exception as e:
            messagebox.showerror(
                "Error", 
                f"Gagal memuat icon:\n{str(e)}"
            )
            return False

    def choose_icon(self):
        """Buka dialog untuk memilih file icon"""
        file_path = filedialog.askopenfilename(
            title="Pilih Icon Aplikasi",
            filetypes=[
                ("Icon files", "*.ico *.png *.gif *.ppm"),
                ("ICO files", "*.ico"),
                ("PNG files", "*.png"),
                ("GIF files", "*.gif"),
                ("All files", "*.*")
            ]
        )
        
        if file_path:
            if self.apply_icon(file_path):
                self.current_icon_path = file_path
                self.save_icon_config(file_path)
                messagebox.showinfo(
                    "Sukses", 
                    f"Icon berhasil diubah!\nPath: {file_path}\n\nIcon akan tersimpan untuk sesi berikutnya."
                )

    def reset_icon(self):
        """Reset icon ke default"""
        try:
            # Hapus icon custom
            self.root.iconbitmap(default='')
            self.current_icon_path = None
            
            # Update config
            config = {}
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    config = json.load(f)
            config['icon_path'] = None
            with open(self.config_file, 'w') as f:
                json.dump(config, f, indent=2)
                
            messagebox.showinfo("Sukses", "Icon direset ke default.")
        except Exception as e:
            messagebox.showerror("Error", f"Gagal reset icon:\n{str(e)}")

    def apply_dark_theme(self):
        BG = "#000000"
        FG = "#00ff00"
        
        self.root.option_add("*Background", BG)
        self.root.option_add("*Foreground", FG)
        self.root.option_add("*Entry.Background", "#0a0a0a")
        self.root.option_add("*Entry.Foreground", FG)
        self.root.option_add("*Entry.InsertBackground", FG)
        self.root.option_add("*Text.Background", "#000000")
        self.root.option_add("*Text.Foreground", FG)
        self.root.option_add("*Text.InsertBackground", FG)
        self.root.option_add("*Button.Background", "#1e1e1e")
        self.root.option_add("*Button.Foreground", FG)
        self.root.option_add("*Button.activeBackground", "#333333")
        self.root.option_add("*Checkbutton.Background", BG)
        self.root.option_add("*Checkbutton.Foreground", FG)
        self.root.option_add("*Checkbutton.activeBackground", BG)
        self.root.option_add("*Label.Background", BG)
        self.root.option_add("*Label.Foreground", FG)
        self.root.option_add("*Frame.Background", BG)
        self.root.option_add("*OptionMenu.Background", "#1e1e1e")
        self.root.option_add("*OptionMenu.Foreground", FG)
        self.root.option_add("*Menu.Background", "#1e1e1e")
        self.root.option_add("*Menu.Foreground", FG)
        self.root.option_add("*Menu.activeBackground", "#333333")
        self.root.option_add("*Menu.activeForeground", FG)

        style = ttk.Style()
        style.theme_use('clam')
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background="#1e1e1e", foreground=FG, padding=[10, 5], font=("Arial", 10, "bold"))
        style.map("TNotebook.Tab",
                  background=[("selected", "#333333")],
                  foreground=[("selected", "#ffffff")])

    def create_widgets(self):
        # --- ATAS: BARIS URL & METODE ---
        frame_url = tk.Frame(self.root, bg="#000000")
        frame_url.pack(pady=10, fill=tk.X, padx=10)

        self.method_var = tk.StringVar(value="GET")
        self.opt_method = tk.OptionMenu(
            frame_url, self.method_var, "GET", "POST", "PUT", "DELETE", "OPTIONS"
        )
        self.opt_method.config(width=8, bg="#1e1e1e", fg="#00ff00", highlightthickness=0, font=("Consolas", 10))
        self.opt_method.pack(side=tk.LEFT, padx=5)
        self.opt_method["menu"].config(bg="#1e1e1e", fg="#00ff00", activebackground="#333333", activeforeground="#00ff00")

        self.entry_url = tk.Entry(frame_url, bg="#0a0a0a", fg="#00ff00", insertbackground="#00ff00", relief=tk.FLAT, font=("Consolas", 10))
        self.entry_url.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, ipady=5)
        self.entry_url.insert(0, "https://httpbin.org")

        # Tombol Custom Icon
        # self.btn_icon = tk.Button(
        #     frame_url,
        #     text="Icon",
        #     command=self.choose_icon,
        #     bg="#4a4a4a",
        #     fg="#00ffff",
        #     activebackground="#5a5a5a",
        #     activeforeground="#00ffff",
        #     font=("Arial", 9, "bold"),
        #     relief=tk.FLAT,
        #     cursor="hand2"
        # )
        # self.btn_icon.pack(side=tk.LEFT, padx=5, ipady=2)

        self.btn_run = tk.Button(
            frame_url,
            text="Send Request",
            command=self.start_request,
            bg="#8b0000",
            fg="white",
            activebackground="#b22222",
            activeforeground="white",
            font=("Arial", 10, "bold"),
            relief=tk.FLAT,
            cursor="hand2"
        )
        self.btn_run.pack(side=tk.LEFT, padx=5, ipady=2)

        self.btn_batal = tk.Button(
            frame_url,
            text="Cancel",
            command=self.cancel_request,
            state=tk.DISABLED,
            bg="#333333",
            fg="white",
            activebackground="#555555",
            activeforeground="white",
            relief=tk.FLAT,
            cursor="hand2"
        )
        self.btn_batal.pack(side=tk.LEFT, padx=5, ipady=2)

        # --- TENGAH: CONFIGURATION TABS (REQUEST PANEL) ---
        self.notebook_req = ttk.Notebook(self.root)
        self.notebook_req.pack(fill=tk.X, padx=10, pady=5)

        # Tab 1: Headers
        self.tab_headers = tk.Frame(self.notebook_req, bg="#000000")
        self.notebook_req.add(self.tab_headers, text=" Headers ")

        lbl_h_hint = tk.Label(
            self.tab_headers,
            text="Masukkan header dengan format 'Key: Value' (Satu per baris):",
            fg="#00ffff", bg="#000000", font=("Consolas", 9)
        )
        lbl_h_hint.pack(anchor="w", padx=5, pady=2)

        self.txt_headers = tk.Text(self.tab_headers, wrap=tk.WORD, height=8, bg="#000000", fg="#00ff00", insertbackground="#00ff00", font=("Consolas", 10), relief=tk.FLAT, bd=0)
        self.txt_headers.pack(fill=tk.BOTH, expand=True, padx=5, pady=2)
        default_headers = (
            "User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101"
            " Firefox/115.0\nAccept: */*\nCookie: session=cyber_test_token_123"
        )
        self.txt_headers.insert(tk.END, default_headers)
        self.txt_headers.bind("<KeyRelease>", lambda e: self.highlight_headers(self.txt_headers))

        # Tab 2: Body Data
        self.tab_body = tk.Frame(self.notebook_req, bg="#000000")
        self.notebook_req.add(self.tab_body, text=" Body Data ")

        self.txt_body = tk.Text(self.tab_body, wrap=tk.WORD, height=8, bg="#000000", fg="#00ff00", insertbackground="#00ff00", font=("Consolas", 10), relief=tk.FLAT, bd=0)
        self.txt_body.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        self.txt_body.insert(tk.END, '{\n    "admin": true,\n    "attack": "sqli\' OR \'1\'=\'1",\n    "id": 1337\n}')
        self.txt_body.bind("<KeyRelease>", lambda e: self.highlight_content(self.txt_body))

        # Tab 3: Security & Proxy Settings
        self.tab_security = tk.Frame(self.notebook_req, bg="#000000")
        self.notebook_req.add(self.tab_security, text=" Proxy & Options ")

        self.ssl_verify_var = tk.BooleanVar(value=False)
        self.chk_ssl = tk.Checkbutton(
            self.tab_security,
            text="Bypass SSL Certificate Verification (Sangat berguna untuk Intercept Burp Suite)",
            variable=self.ssl_verify_var,
            bg="#000000", fg="#00ff00", activebackground="#000000", activeforeground="#00ff00",
            selectcolor="#0a0a0a", font=("Consolas", 9)
        )
        self.chk_ssl.pack(anchor="w", padx=10, pady=10)

        frame_proxy = tk.Frame(self.tab_security, bg="#000000")
        frame_proxy.pack(anchor="w", padx=10, pady=5, fill=tk.X)

        self.proxy_var = tk.BooleanVar(value=False)
        self.chk_proxy = tk.Checkbutton(
            frame_proxy, text="Gunakan HTTP Proxy:", variable=self.proxy_var,
            bg="#000000", fg="#00ff00", activebackground="#000000", activeforeground="#00ff00",
            selectcolor="#0a0a0a", font=("Consolas", 9)
        )
        self.chk_proxy.pack(side=tk.LEFT)

        self.entry_proxy = tk.Entry(frame_proxy, width=30, bg="#0a0a0a", fg="#00ff00", insertbackground="#00ff00", relief=tk.FLAT, font=("Consolas", 10))
        self.entry_proxy.pack(side=tk.LEFT, padx=5, ipady=3)
        self.entry_proxy.insert(0, "127.0.0.1:8080")

        # --- BAWAH: STATUS BAR & RESPONSE PANEL ---
        self.lbl_status = tk.Label(
            self.root, text="Status Code: -", font=("Consolas", 11, "bold"), fg="#00ff00", bg="#000000"
        )
        self.lbl_status.pack(anchor="w", padx=10, pady=5)

        self.notebook_res = ttk.Notebook(self.root)
        self.notebook_res.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
      
        self.tab_res_body = tk.Frame(self.notebook_res, bg="#000000")
        self.notebook_res.add(self.tab_res_body, text=" Response Body ")
        self.txt_response = tk.Text(self.tab_res_body, wrap=tk.WORD, bg="#000000", fg="#00ff00", insertbackground="#00ff00", font=("Consolas", 10), relief=tk.FLAT, bd=0)
        self.txt_response.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        self.tab_res_headers = tk.Frame(self.notebook_res, bg="#000000")
        self.notebook_res.add(self.tab_res_headers, text=" Response Headers ")
        self.txt_res_headers = tk.Text(self.tab_res_headers, wrap=tk.WORD, bg="#000000", fg="#00ff00", insertbackground="#00ff00", font=("Consolas", 10), relief=tk.FLAT, bd=0)
        self.txt_res_headers.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        for txt in [self.txt_headers, self.txt_body, self.txt_response, self.txt_res_headers]:
            txt.tag_config("json_key", foreground="#00ffff")
            txt.tag_config("json_string", foreground="#ffff00")
            txt.tag_config("json_number", foreground="#ff00ff")
            txt.tag_config("json_boolean", foreground="#ff4500")
            txt.tag_config("header_key", foreground="#00ffff")

    def highlight_json(self, text_widget):
        for tag in ["json_key", "json_string", "json_number", "json_boolean"]:
            text_widget.tag_remove(tag, "1.0", tk.END)
            
        lines = text_widget.get("1.0", tk.END).split('\n')
        for i, line in enumerate(lines, start=1):
            key_match = re.match(r'^(\s*)"((?:[^"\\]|\\.)*)"(\s*):', line)
            if key_match:
                start = len(key_match.group(1))
                end = start + len(f'"{key_match.group(2)}"')
                text_widget.tag_add("json_key", f"{i}.{start}", f"{i}.{end}")
                
            val_match = re.search(r':\s*"((?:[^"\\]|\\.)*)"', line)
            if val_match:
                val_str = f'"{val_match.group(1)}"'
                start_idx = line.find(val_str, line.find(':'))
                if start_idx != -1:
                    text_widget.tag_add("json_string", f"{i}.{start_idx}", f"{i}.{start_idx+len(val_str)}")
                    
            num_match = re.search(r':\s*(-?\d+\.?\d*)', line)
            if num_match:
                val_str = num_match.group(1)
                start_idx = line.find(val_str, line.find(':'))
                if start_idx != -1:
                    text_widget.tag_add("json_number", f"{i}.{start_idx}", f"{i}.{start_idx+len(val_str)}")
                    
            bool_match = re.search(r':\s*(true|false|null)', line)
            if bool_match:
                val_str = bool_match.group(1)
                start_idx = line.find(val_str, line.find(':'))
                if start_idx != -1:
                    text_widget.tag_add("json_boolean", f"{i}.{start_idx}", f"{i}.{start_idx+len(val_str)}")

    def highlight_headers(self, text_widget):
        text_widget.tag_remove("header_key", "1.0", tk.END)
        lines = text_widget.get("1.0", tk.END).split('\n')
        for i, line in enumerate(lines, start=1):
            header_match = re.match(r'^([A-Za-z0-9\-]+):', line)
            if header_match:
                text_widget.tag_add("header_key", f"{i}.0", f"{i}.{len(header_match.group(1))}")

    def highlight_content(self, text_widget):
        content = text_widget.get("1.0", tk.END).strip()
        if content.startswith("{") or content.startswith("["):
            self.highlight_json(text_widget)

    def start_request(self):
        url = self.entry_url.get().strip()
        if not url:
            messagebox.showwarning("Peringatan", "URL wajib diisi!")
            return

        self.is_running = True
        self.btn_run.config(state=tk.DISABLED)
        self.btn_batal.config(state=tk.NORMAL)
        self.lbl_status.config(text="Status Code: Sending Request...", fg="#ffff00")

        self.txt_response.delete("1.0", tk.END)
        self.txt_res_headers.delete("1.0", tk.END)

        method = self.method_var.get()
        raw_headers = self.txt_headers.get("1.0", tk.END).strip()
        body_data = self.txt_body.get("1.0", tk.END).strip()

        self.thread = threading.Thread(
            target=self.execute_cyber_request,
            args=(url, method, raw_headers, body_data),
        )
        self.thread.daemon = True
        self.thread.start()

    def parse_custom_headers(self, raw_headers_text):
        headers_dict = {}
        if not raw_headers_text:
            return headers_dict

        for line in raw_headers_text.split("\n"):
            if ":" in line:
                key, val = line.split(":", 1)
                headers_dict[key.strip()] = val.strip()
        return headers_dict

    def execute_cyber_request(self, url, method, raw_headers, body_data):
        try:
            headers = self.parse_custom_headers(raw_headers)

            data_bytes = None
            if method in ["POST", "PUT", "DELETE"] and body_data:
                data_bytes = body_data.encode("utf-8", errors="ignore")
                if "Content-Type" not in headers:
                    headers["Content-Type"] = "application/json"

            handlers = []

            if self.proxy_var.get():
                proxy_address = self.entry_proxy.get().strip()
                proxy_handler = urllib.request.ProxyHandler(
                    {"http": proxy_address, "https": proxy_address}
                )
                handlers.append(proxy_handler)

            if self.ssl_verify_var.get():
                ssl_context = ssl._create_unverified_context()
                https_handler = urllib.request.HTTPSHandler(context=ssl_context)
                handlers.append(https_handler)

            opener = urllib.request.build_opener(*handlers)
            urllib.request.install_opener(opener)

            req = urllib.request.Request(
                url, data=data_bytes, headers=headers, method=method
            )

            with urllib.request.urlopen(req) as response:
                if not self.is_running:
                    return

                status_code = response.getcode()
                res_headers = response.info()
                response_text = response.read().decode("utf-8", errors="ignore")

                if "application/json" in res_headers.get("Content-Type", ""):
                    try:
                        json_obj = json.loads(response_text)
                        response_text = json.dumps(json_obj, indent=4)
                    except json.JSONDecodeError:
                        pass

                if self.is_running:
                    self.update_gui_results(
                        status_code, str(res_headers), response_text
                    )

        except urllib.error.HTTPError as e:
            if self.is_running:
                error_body = e.read().decode("utf-8", errors="ignore")
                self.update_gui_results(e.code, str(e.headers), error_body or str(e))
        except Exception as e:
            if self.is_running:
                self.lbl_status.config(
                    text="Status Code: Connection Error", fg="#ff0000"
                )
                self.txt_response.delete("1.0", tk.END)
                self.txt_response.insert(
                    tk.END, f"Terjadi Kesalahan Jaringan/Konfigurasi:\n{str(e)}"
                )
        finally:
            self.reset_buttons()

    def cancel_request(self):
        if self.is_running:
            self.is_running = False
            self.lbl_status.config(text="Status Code: Cancelled", fg="#888888")
            self.txt_response.delete("1.0", tk.END)
            self.txt_response.insert(tk.END, "Proses interupsi manual diaktifkan.")
            self.reset_buttons()

    def update_gui_results(self, status, headers_text, body_text):
        if 200 <= status < 300:
            color = "#00ff00"
        elif 300 <= status < 400:
            color = "#00ffff"
        else:
            color = "#ff0000"

        self.lbl_status.config(
            text=f"Status Code: {status}",
            fg=color
        )

        self.txt_res_headers.delete("1.0", tk.END)
        self.txt_response.delete("1.0", tk.END)

        self.txt_res_headers.insert(tk.END, headers_text)
        self.txt_response.insert(tk.END, body_text)
        
        self.highlight_headers(self.txt_res_headers)
        self.highlight_content(self.txt_response)
    
    def reset_buttons(self):
        self.is_running = False
        self.btn_run.config(state=tk.NORMAL)
        self.btn_batal.config(state=tk.DISABLED)
        
if __name__ == "__main__":
    root = tk.Tk()
    app = CyberHTTPToolApp(root)
    root.mainloop()