"""
Cyber Security Tool Suite - Main Application
Advanced penetration testing tool with modern GUI
"""

import os
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk


# ============================================================================
# SPLASH SCREEN
# ============================================================================
class SplashScreen:
    """Professional Splash Screen with Logo"""
    
    def __init__(self, root, logo_path, on_complete):
        self.root = root
        self.logo_path = logo_path
        self.on_complete = on_complete
        self.progress = 0
        self.loading_text = "Initializing..."
        
        self.create_splash()
        self.start_loading()
    
    def create_splash(self):
        """Create splash screen window"""
        self.splash = tk.Toplevel(self.root)
        self.splash.title("Cyber Security")
        self.splash.geometry("500x350")
        self.splash.configure(bg="#000000")
        self.splash.overrideredirect(True) 
        self.splash.attributes('-topmost', True)  
        
        self.splash.update_idletasks()
        screen_width = self.splash.winfo_screenwidth()
        screen_height = self.splash.winfo_screenheight()
        x = (screen_width - 500) // 2
        y = (screen_height - 350) // 2
        self.splash.geometry(f"500x350+{x}+{y}")
        
        container = tk.Frame(self.splash, bg="#000000")
        container.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Logo
        try:
            if os.path.exists(self.logo_path):
                self.logo_image = tk.PhotoImage(file=self.logo_path)
                # Resize logo if needed (max 150x150)
                max_size = 150
                if self.logo_image.width() > max_size or self.logo_image.height() > max_size:
                    # Simple scaling
                    scale = max_size / max(self.logo_image.width(), self.logo_image.height())
                    new_width = int(self.logo_image.width() * scale)
                    new_height = int(self.logo_image.height() * scale)
                    self.logo_image = self.logo_image.subsample(
                        max(1, self.logo_image.width() // new_width),
                        max(1, self.logo_image.height() // new_height)
                    )
                
                logo_label = tk.Label(
                    container, 
                    image=self.logo_image,
                    bg="#000000"
                )
                logo_label.pack(pady=(20, 10))
            else:
                # Fallback text if logo not found
                logo_label = tk.Label(
                    container,
                    text="️",
                    font=("Consolas", 48),
                    bg="#000000",
                    fg="#00ff00"
                )
                logo_label.pack(pady=(20, 10))
        except Exception as e:
            print(f"[!] Logo load error: {e}")
            logo_label = tk.Label(
                container,
                text="🛡️",
                font=("Consolas", 48),
                bg="#000000",
                fg="#00ff00"
            )
            logo_label.pack(pady=(20, 10))
        
        # Title
        title_label = tk.Label(
            container,
            text="CYBER SECURITY TOOL",
            font=("Consolas", 16, "bold"),
            bg="#000000",
            fg="#00ff00"
        )
        title_label.pack(pady=5)
        
        # Subtitle
        subtitle_label = tk.Label(
            container,
            text="Advanced Penetration Testing Framework",
            font=("Consolas", 9),
            bg="#000000",
            fg="#00ffff"
        )
        subtitle_label.pack(pady=2)
        
        # Version
        version_label = tk.Label(
            container,
            text="Version 1.0.0",
            font=("Consolas", 8),
            bg="#000000",
            fg="#888888"
        )
        version_label.pack(pady=2)
        
        # Separator
        separator = tk.Frame(container, bg="#333333", height=1)
        separator.pack(fill=tk.X, pady=15)
        
        # Loading text
        self.loading_label = tk.Label(
            container,
            text="Initializing...",
            font=("Consolas", 9),
            bg="#000000",
            fg="#00ff00"
        )
        self.loading_label.pack(pady=5)
        
        # Progress bar
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(
            container,
            variable=self.progress_var,
            maximum=100,
            mode='determinate',
            length=300
        )
        self.progress_bar.pack(pady=10)
        
        # Copyright
        copyright_label = tk.Label(
            container,
            text="© 2026 Cyber Security Tool",
            font=("Consolas", 7),
            bg="#000000",
            fg="#555555"
        )
        copyright_label.pack(pady=10)
    
    def start_loading(self):
        """Start loading simulation"""
        # Simulate loading in background
        def loading_task():
            loading_messages = [
                "Loading modules...",
                "Initializing Burp Suite Client...",
                "Loading Nmap Scanner...",
                "Preparing SQL Injection Tester...",
                "Loading CVE Database...",
                "Initializing payloads...",
                "Setting up UI...",
                "Ready!"
            ]
            
            for i, msg in enumerate(loading_messages):
                time.sleep(0.3)
                self.progress = ((i + 1) / len(loading_messages)) * 100
                self.loading_text = msg
                self.splash.after(0, self.update_progress)
            
            # Wait a bit more
            time.sleep(0.5)
            self.splash.after(0, self.close_splash)
        
        thread = threading.Thread(target=loading_task, daemon=True)
        thread.start()
    
    def update_progress(self):
        """Update progress bar and text"""
        self.progress_var.set(self.progress)
        self.loading_label.config(text=self.loading_text)
    
    def close_splash(self):
        """Close splash screen and call callback"""
        self.splash.destroy()
        if self.on_complete:
            self.on_complete()


# ============================================================================
# MAIN APPLICATION
# ============================================================================
class AdvancedCyberSuiteApp:

    def __init__(self, root):
        self.root = root
        self.root.title("Cyber Security Tool")
        self.root.geometry("1100x800")
        self.root.configure(bg="#000000")
        
        self.root.withdraw()
        
        # Get logo path
        current_dir = os.path.dirname(os.path.abspath(__file__))
        self.logo_path = os.path.join(current_dir, "lib", "logo.png")
        
        # Show splash screen
        self.show_splash()
    
    def show_splash(self):
        """Show splash screen then main app"""
        def on_splash_complete():
            # Show main window
            self.root.deiconify()
            
            # Set icon
            self.set_app_icon()
            
            # Apply theme
            self.apply_dark_theme()
            
            # Create layout
            self.create_main_layout()
            
            # Center window
            self.root.update_idletasks()
            screen_width = self.root.winfo_screenwidth()
            screen_height = self.root.winfo_screenheight()
            x = (screen_width - 1100) // 2
            y = (screen_height - 800) // 2
            self.root.geometry(f"1100x800+{x}+{y}")
        
        SplashScreen(self.root, self.logo_path, on_splash_complete)
    
    def set_app_icon(self):
        """Set application icon from lib/logo.png"""
        icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib", "logo.png")
        
        if os.path.exists(icon_path):
            try:
                self.app_icon = tk.PhotoImage(file=icon_path)
                self.root.iconphoto(True, self.app_icon)
                print(f"[OK] Icon loaded from: {icon_path}")
            except Exception as e:
                print(f"[!] Gagal memuat ikon: {e}")
        else:
            print(f"[!] Berkas ikon tidak ditemukan di: {icon_path}")

    def apply_dark_theme(self):
        """Apply dark theme globally"""
        BG = "#000000"
        FG = "#00ff00"

        self.root.option_add("*Background", BG)
        self.root.option_add("*Foreground", FG)
        self.root.option_add("*Entry.Background", "#0a0a0a")
        self.root.option_add("*Entry.Foreground", FG)
        self.root.option_add("*Entry.InsertBackground", FG)
        self.root.option_add("*Text.Background", BG)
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

        style = ttk.Style()
        style.theme_use('clam')
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background="#1e1e1e", foreground=FG, 
                       padding=[10, 5], font=("Consolas", 10, "bold"))
        style.map("TNotebook.Tab",
                  background=[("selected", "#333333")],
                  foreground=[("selected", "#ffffff")])

    def create_main_layout(self):
        """Create main layout with all tabs"""
        self.main_notebook = ttk.Notebook(self.root)
        self.main_notebook.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        self.tab_burpsuite = tk.Frame(self.main_notebook, bg="#000000")
        self.main_notebook.add(self.tab_burpsuite, text="HTTP Requester  ")
        self.burp_client = BurpSuiteClient(self.tab_burpsuite)

        self.tab_nmap = tk.Frame(self.main_notebook, bg="#000000")
        self.main_notebook.add(self.tab_nmap, text="Port Scanner  ")
        self.nmap_scanner = NmapScanner(self.tab_nmap)

        self.tab_sqlmap = tk.Frame(self.main_notebook, bg="#000000")
        self.main_notebook.add(self.tab_sqlmap, text="SQL Injection Tester  ")
        self.sqlmap_tool = SQLMapTool(self.tab_sqlmap)

        self.tab_nuclei = tk.Frame(self.main_notebook, bg="#000000")
        self.main_notebook.add(self.tab_nuclei, text=" CVE Scanner  ")
        self.nuclei_scanner = NucleiScanner(self.tab_nuclei)

        self.tab_hash = tk.Frame(self.main_notebook, bg="#000000")
        self.main_notebook.add(self.tab_hash, text=" Hash Cracker  ")
        self.hash_tool = HashTool(self.tab_hash)

# ============================================================================
# IMPORTS (setelah class definitions untuk menghindari circular import)
# ============================================================================
from lib.BurpSuite.burpsite import BurpSuiteClient
from lib.hash.hash import HashTool
from lib.Nmap.nmap import NmapScanner
from lib.nuclei.nuclei import NucleiScanner
from lib.sqlmap import SQLMapTool

if __name__ == "__main__":
    root = tk.Tk()
    app = AdvancedCyberSuiteApp(root)
    root.mainloop()