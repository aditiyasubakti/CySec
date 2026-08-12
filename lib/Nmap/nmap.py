"""
Nmap-Style Port Scanner - ULTRA POWERFUL EDITION
Modular design with separated components (OS Detector & Vuln Scanner)
With Resizable Panels using PanedWindow
"""

import ipaddress
import json
import os
import queue
import random
import re
import socket
import ssl
import struct
import threading
import time
import tkinter as tk
import xml.etree.ElementTree as ET
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

# ✅ Import Database & Export
from lib.Nmap.lib.nmap_db import (COMMON_SERVICES, SERVICE_PROBES,
                                  SERVICE_VERSION_PATTERNS, get_port_list,
                                  get_service_for_port, get_timing_config)
from lib.Nmap.lib.nmap_export import NmapExporter
# ✅ Import Modular OS Detector & Vulnerability Scanner
from lib.Nmap.lib.os_detector import detect_os, format_os_output
from lib.Nmap.lib.vuln_scanner import (format_vulnerabilities,
                                       scan_vulnerabilities)


# ============================================================================
# CLASS: NMAP SCANNER - ULTRA POWERFUL
# ============================================================================
class NmapScanner:
    """Nmap-Style Port Scanner - ULTRA POWERFUL EDITION"""
    
    def __init__(self, parent):
        self.parent = parent
        self.is_scanning = False
        self.print_lock = threading.Lock()
        self.port_queue = queue.Queue()
        self.all_results = []
        self.scan_stats = {
            'total_ports': 0,
            'scanned_ports': 0,
            'open_ports': 0,
            'start_time': None,
            'elapsed': 0,
        }
        
        self.build_ui()
    
    def build_ui(self):
        """Build Enhanced Nmap Scanner UI - WITH RESIZABLE PANELS"""
        
        # =========================================================================
        # MAIN PANED WINDOW (VERTICAL)
        # =========================================================================
        main_paned = tk.PanedWindow(self.parent, orient=tk.VERTICAL, 
                                   bg="#000000", sashwidth=6, sashrelief=tk.RAISED,
                                   sashpad=2, borderwidth=0)
        main_paned.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        top_frame = tk.Frame(main_paned, bg="#000000")
        main_paned.add(top_frame, minsize=400, stretch="never")
        
        # =========================================================================
        # 1. TARGET CONFIGURATION
        # =========================================================================
        frame_input = tk.LabelFrame(top_frame, text=" 🎯 Target Configuration ", 
                                   bg="#0a0a0a", fg="#00ff00", font=("Consolas", 10, "bold"),
                                   bd=2, relief=tk.GROOVE)
        frame_input.pack(fill=tk.X, pady=(5, 5), padx=5)
        
        target_frame = tk.Frame(frame_input, bg="#0a0a0a")
        target_frame.pack(fill=tk.X, padx=10, pady=8)
        
        tk.Label(target_frame, text="Target(s):", bg="#0a0a0a", fg="#00ff00", 
                font=("Consolas", 9, "bold"), width=10, anchor="w").pack(side=tk.LEFT)
        
        self.entry_host = tk.Entry(target_frame, width=50, bg="#1e1e1e", fg="#00ff00", 
                                  insertbackground="#00ff00", font=("Consolas", 10),
                                  relief=tk.FLAT, bd=1)
        self.entry_host.pack(side=tk.LEFT, padx=5, ipady=3)
        self.entry_host.insert(0, "127.0.0.1")
        
        file_frame = tk.Frame(frame_input, bg="#0a0a0a")
        file_frame.pack(fill=tk.X, padx=10, pady=5)
        
        tk.Label(file_frame, text="Target File:", bg="#0a0a0a", fg="#00ff00", 
                font=("Consolas", 9), width=10, anchor="w").pack(side=tk.LEFT)
        
        self.entry_target_file = tk.Entry(file_frame, width=40, bg="#1e1e1e", fg="#00ff00", 
                                         insertbackground="#00ff00", font=("Consolas", 9),
                                         relief=tk.FLAT, bd=1)
        self.entry_target_file.pack(side=tk.LEFT, padx=5, ipady=2)
        
        self.btn_browse_targets = tk.Button(file_frame, text="📂 Browse", 
                                           command=self.browse_target_file,
                                           bg="#2d2d2d", fg="#00ff00", relief=tk.FLAT,
                                           font=("Consolas", 8, "bold"), padx=10)
        self.btn_browse_targets.pack(side=tk.LEFT, padx=5)
        
        perf_frame = tk.Frame(frame_input, bg="#0a0a0a")
        perf_frame.pack(fill=tk.X, padx=10, pady=5)
        
        port_frame = tk.Frame(perf_frame, bg="#0a0a0a")
        port_frame.pack(side=tk.LEFT, padx=5)
        
        tk.Label(port_frame, text="Port Range:", bg="#0a0a0a", fg="#00ff00", 
                font=("Consolas", 9)).pack(side=tk.LEFT, padx=5)
        
        self.entry_start_port = tk.Entry(port_frame, width=6, bg="#1e1e1e", fg="#00ff00", 
                                        insertbackground="#00ff00", font=("Consolas", 9),
                                        relief=tk.FLAT, bd=1)
        self.entry_start_port.pack(side=tk.LEFT, ipady=2)
        self.entry_start_port.insert(0, "1")
        
        tk.Label(port_frame, text="-", bg="#0a0a0a", fg="#00ff00", 
                font=("Consolas", 9)).pack(side=tk.LEFT, padx=3)
        
        self.entry_end_port = tk.Entry(port_frame, width=6, bg="#1e1e1e", fg="#00ff00", 
                                      insertbackground="#00ff00", font=("Consolas", 9),
                                      relief=tk.FLAT, bd=1)
        self.entry_end_port.pack(side=tk.LEFT, ipady=2)
        self.entry_end_port.insert(0, "1024")
        
        thread_frame = tk.Frame(perf_frame, bg="#0a0a0a")
        thread_frame.pack(side=tk.LEFT, padx=20)
        
        tk.Label(thread_frame, text="Threads:", bg="#0a0a0a", fg="#00ff00", 
                font=("Consolas", 9)).pack(side=tk.LEFT, padx=5)
        
        self.entry_threads = tk.Entry(thread_frame, width=8, bg="#1e1e1e", fg="#00ff00", 
                                     insertbackground="#00ff00", font=("Consolas", 9),
                                     relief=tk.FLAT, bd=1)
        self.entry_threads.pack(side=tk.LEFT, ipady=2)
        self.entry_threads.insert(0, "150")
        
        tk.Label(thread_frame, text="Timeout:", bg="#0a0a0a", fg="#00ff00", 
                font=("Consolas", 9)).pack(side=tk.LEFT, padx=15)
        
        self.entry_timeout = tk.Entry(thread_frame, width=8, bg="#1e1e1e", fg="#00ff00", 
                                     insertbackground="#00ff00", font=("Consolas", 9),
                                     relief=tk.FLAT, bd=1)
        self.entry_timeout.pack(side=tk.LEFT, ipady=2)
        self.entry_timeout.insert(0, "0.5")
        
        # =========================================================================
        # 2. ADVANCED SCAN OPTIONS
        # =========================================================================
        frame_advanced = tk.LabelFrame(top_frame, text=" ⚡ Advanced Scan Options ", 
                                      bg="#0a0a0a", fg="#ff00ff", font=("Consolas", 10, "bold"),
                                      bd=2, relief=tk.GROOVE)
        frame_advanced.pack(fill=tk.X, pady=(0, 5), padx=5)
        
        scan_frame = tk.Frame(frame_advanced, bg="#0a0a0a")
        scan_frame.pack(fill=tk.X, padx=10, pady=8)
        
        tk.Label(scan_frame, text="Scan Types:", bg="#0a0a0a", fg="#00ffff", 
                font=("Consolas", 9, "bold")).pack(side=tk.LEFT, padx=5)
        
        tk.Frame(scan_frame, bg="#333333", height=1).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        
        self.scan_type_vars = {
            'tcp_connect': tk.BooleanVar(value=True),
            'tcp_syn': tk.BooleanVar(value=False),
            'udp': tk.BooleanVar(value=False),
            'ack': tk.BooleanVar(value=False),
            'fin': tk.BooleanVar(value=False),
            'null': tk.BooleanVar(value=False),
            'xmas': tk.BooleanVar(value=False),
        }
        
        scan_types_frame = tk.Frame(scan_frame, bg="#0a0a0a")
        scan_types_frame.pack(side=tk.LEFT, padx=5)
        
        for scan_type, var in self.scan_type_vars.items():
            chk = tk.Checkbutton(scan_types_frame, text=scan_type.upper().replace('_', '-'), 
                               variable=var, bg="#0a0a0a", fg="#00ff00", 
                               selectcolor="#1e1e1e", font=("Consolas", 8),
                               activebackground="#0a0a0a", activeforeground="#00ff00")
            chk.pack(side=tk.LEFT, padx=3)
        
        detect_frame = tk.Frame(frame_advanced, bg="#0a0a0a")
        detect_frame.pack(fill=tk.X, padx=10, pady=5)
        
        tk.Label(detect_frame, text="Detection:", bg="#0a0a0a", fg="#00ffff", 
                font=("Consolas", 9, "bold")).pack(side=tk.LEFT, padx=5)
        
        tk.Frame(detect_frame, bg="#333333", height=1).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        
        detect_options_frame = tk.Frame(detect_frame, bg="#0a0a0a")
        detect_options_frame.pack(side=tk.LEFT, padx=5)
        
        self.detect_service_var = tk.BooleanVar(value=True)
        self.detect_os_var = tk.BooleanVar(value=False)
        self.detect_vuln_var = tk.BooleanVar(value=False)
        self.ssl_analyze_var = tk.BooleanVar(value=False)
        self.http_enum_var = tk.BooleanVar(value=False)
        self.aggressive_var = tk.BooleanVar(value=False)
        
        chk_configs = [
            ('-sV (Service)', self.detect_service_var, '#00ff00'),
            ('-O (OS)', self.detect_os_var, '#00ffff'),
            ('--vuln (Vulns)', self.detect_vuln_var, '#ff0000'),
            ('--ssl (SSL/TLS)', self.ssl_analyze_var, '#ffff00'),
            ('--http-enum', self.http_enum_var, '#ff00ff'),
            ('-A (Aggressive)', self.aggressive_var, '#ff8c00'),
        ]
        
        for text, var, color in chk_configs:
            chk = tk.Checkbutton(detect_options_frame, text=text, 
                               variable=var, bg="#0a0a0a", fg=color, 
                               selectcolor="#1e1e1e", font=("Consolas", 8, "bold"),
                               activebackground="#0a0a0a", activeforeground=color)
            chk.pack(side=tk.LEFT, padx=3)
        
        self.btn_aggressive = tk.Button(detect_options_frame, text="⚡ Aggressive Mode", 
                                       command=self.enable_aggressive_mode,
                                       bg="#ff00ff", fg="white", relief=tk.FLAT,
                                       font=("Consolas", 8, "bold"), padx=10, pady=2)
        self.btn_aggressive.pack(side=tk.LEFT, padx=10)
        
        timing_frame = tk.Frame(frame_advanced, bg="#0a0a0a")
        timing_frame.pack(fill=tk.X, padx=10, pady=5)
        
        tk.Label(timing_frame, text="Timing:", bg="#0a0a0a", fg="#00ffff", 
                font=("Consolas", 9, "bold")).pack(side=tk.LEFT, padx=5)
        
        tk.Frame(timing_frame, bg="#333333", height=1).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        
        timing_options_frame = tk.Frame(timing_frame, bg="#0a0a0a")
        timing_options_frame.pack(side=tk.LEFT, padx=5)
        
        self.timing_var = tk.StringVar(value="T3")
        for timing in ["T0", "T1", "T2", "T3", "T4", "T5"]:
            rb = tk.Radiobutton(timing_options_frame, text=timing, variable=self.timing_var, 
                              value=timing, bg="#0a0a0a", fg="#00ff00", 
                              selectcolor="#1e1e1e", font=("Consolas", 8),
                              activebackground="#0a0a0a", activeforeground="#00ff00")
            rb.pack(side=tk.LEFT, padx=3)
        
        tk.Label(timing_frame, text="Version Intensity:", bg="#0a0a0a", fg="#00ffff", 
                font=("Consolas", 9)).pack(side=tk.LEFT, padx=20)
        
        intensity_frame = tk.Frame(timing_frame, bg="#0a0a0a")
        intensity_frame.pack(side=tk.LEFT, padx=5)
        
        self.version_intensity_var = tk.StringVar(value="7")
        for intensity in ["0", "1", "5", "7", "9"]:
            rb = tk.Radiobutton(intensity_frame, text=intensity, 
                              variable=self.version_intensity_var, 
                              value=intensity, bg="#0a0a0a", fg="#00ff00", 
                              selectcolor="#1e1e1e", font=("Consolas", 8))
            rb.pack(side=tk.LEFT, padx=2)
        
        preset_frame = tk.Frame(frame_advanced, bg="#0a0a0a")
        preset_frame.pack(fill=tk.X, padx=10, pady=5)
        
        tk.Label(preset_frame, text="Ports:", bg="#0a0a0a", fg="#00ffff", 
                font=("Consolas", 9, "bold")).pack(side=tk.LEFT, padx=5)
        
        tk.Frame(preset_frame, bg="#333333", height=1).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        
        preset_options_frame = tk.Frame(preset_frame, bg="#0a0a0a")
        preset_options_frame.pack(side=tk.LEFT, padx=5)
        
        self.port_preset_var = tk.StringVar(value="custom")
        presets = [("top100", "Top 100"), ("top1000", "Top 1000"), 
                   ("all", "All (1-65535)"), ("custom", "Custom")]
        
        for value, label in presets:
            rb = tk.Radiobutton(preset_options_frame, text=label, 
                              variable=self.port_preset_var, value=value,
                              bg="#0a0a0a", fg="#00ff00", selectcolor="#1e1e1e", 
                              font=("Consolas", 8), activebackground="#0a0a0a", 
                              activeforeground="#00ff00")
            rb.pack(side=tk.LEFT, padx=3)
        
        # =========================================================================
        # 3. CONTROLS & PROGRESS
        # =========================================================================
        frame_controls = tk.Frame(top_frame, bg="#000000")
        frame_controls.pack(fill=tk.X, pady=(0, 5), padx=5)
        
        btn_frame = tk.Frame(frame_controls, bg="#000000")
        btn_frame.pack(side=tk.LEFT, padx=5)
        
        self.btn_scan = tk.Button(btn_frame, text="🚀 START SCAN", command=self.start_scan,
                                 bg="#8b0000", fg="white", relief=tk.FLAT,
                                 font=("Consolas", 10, "bold"), padx=15, pady=8)
        self.btn_scan.pack(side=tk.LEFT, padx=3)
        
        self.btn_stop = tk.Button(btn_frame, text="⛔ STOP", command=self.stop_scan,
                                 state=tk.DISABLED, bg="#333333", fg="white", relief=tk.FLAT,
                                 font=("Consolas", 10, "bold"), padx=15, pady=8)
        self.btn_stop.pack(side=tk.LEFT, padx=3)
        
        self.btn_export = tk.Button(btn_frame, text=" EXPORT", command=self.export_results,
                                   bg="#006400", fg="white", relief=tk.FLAT,
                                   font=("Consolas", 10, "bold"), padx=15, pady=8)
        self.btn_export.pack(side=tk.LEFT, padx=3)
        
        self.btn_clear = tk.Button(btn_frame, text="🗑️ CLEAR", command=self.clear_results,
                                  bg="#4a4a4a", fg="white", relief=tk.FLAT,
                                  font=("Consolas", 10, "bold"), padx=15, pady=8)
        self.btn_clear.pack(side=tk.LEFT, padx=3)
        
        progress_frame = tk.Frame(frame_controls, bg="#000000")
        progress_frame.pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=10)
        
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(progress_frame, variable=self.progress_var, 
                                           maximum=100, mode='determinate')
        self.progress_bar.pack(fill=tk.X, pady=(0, 3))
        
        self.lbl_progress = tk.Label(progress_frame, text="Status: Ready", 
                                    font=("Consolas", 9, "bold"), fg="#00ff00", bg="#000000",
                                    anchor="w")
        self.lbl_progress.pack(fill=tk.X)
        
        self.lbl_stats = tk.Label(progress_frame, 
                                 text="Ports: 0/0 | Open: 0 | Time: 00:00 | Speed: 0 ports/sec", 
                                 font=("Consolas", 8), fg="#00ffff", bg="#000000",
                                 anchor="w")
        self.lbl_stats.pack(fill=tk.X)
        
        # =========================================================================
        # RESULTS PANED WINDOW (VERTICAL)
        # =========================================================================
        results_paned = tk.PanedWindow(top_frame, orient=tk.VERTICAL, 
                                      bg="#000000", sashwidth=6, sashrelief=tk.RAISED,
                                      sashpad=2, borderwidth=0)
        results_paned.pack(fill=tk.BOTH, expand=True, pady=(0, 5), padx=5)
        
        # =========================================================================
        # 4. RESULTS TABLE
        # =========================================================================
        frame_results = tk.LabelFrame(results_paned, 
                                     text=" 📊 Scan Results (Double-click to copy, Right-click for menu) ", 
                                     bg="#0a0a0a", fg="#00ff00", font=("Consolas", 10, "bold"),
                                     bd=2, relief=tk.GROOVE)
        results_paned.add(frame_results, minsize=200, height=300)
        
        tree_container = tk.Frame(frame_results, bg="#0a0a0a")
        tree_container.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        columns = ("port", "protocol", "status", "service", "version", "banner")
        
        self.tree = ttk.Treeview(tree_container, columns=columns, show="headings", style="Treeview")
        self.tree.heading("port", text="Port")
        self.tree.heading("protocol", text="Protocol")
        self.tree.heading("status", text="Status")
        self.tree.heading("service", text="Service")
        self.tree.heading("version", text="Version")
        self.tree.heading("banner", text="Banner/Info")
        
        self.tree.column("port", width=70, anchor="center", minwidth=60)
        self.tree.column("protocol", width=80, anchor="center", minwidth=70)
        self.tree.column("status", width=100, anchor="center", minwidth=80)
        self.tree.column("service", width=120, anchor="w", minwidth=100)
        self.tree.column("version", width=130, anchor="w", minwidth=100)
        self.tree.column("banner", width=500, anchor="w", minwidth=200)
        
        scrollbar_v = ttk.Scrollbar(tree_container, orient=tk.VERTICAL, command=self.tree.yview)
        scrollbar_h = ttk.Scrollbar(tree_container, orient=tk.HORIZONTAL, command=self.tree.xview)
        
        self.tree.configure(yscrollcommand=scrollbar_v.set, xscrollcommand=scrollbar_h.set)
        
        self.tree.grid(row=0, column=0, sticky="nsew")
        scrollbar_v.grid(row=0, column=1, sticky="ns")
        scrollbar_h.grid(row=1, column=0, sticky="ew")
        
        tree_container.grid_rowconfigure(0, weight=1)
        tree_container.grid_columnconfigure(0, weight=1)

        style = ttk.Style()
        style.configure("Treeview", 
                       background="#0a0a0a", 
                       foreground="#00ff00", 
                       fieldbackground="#0a0a0a", 
                       font=("Consolas", 9),
                       rowheight=25)
        style.configure("Treeview.Heading", 
                       background="#1e1e1e", 
                       foreground="#00ffff", 
                       font=("Consolas", 9, "bold"),
                       relief=tk.FLAT)
        style.map("Treeview", 
                 background=[('selected', '#333333')], 
                 foreground=[('selected', '#00ffff')])
        
        self.tree.tag_configure('open', foreground='#00ff00')
        self.tree.tag_configure('open_udp', foreground='#00ffff')
        self.tree.tag_configure('filtered', foreground='#ffff00')
        self.tree.tag_configure('closed', foreground='#888888')
        self.tree.tag_configure('vuln', foreground='#ff0000', font=("Consolas", 9, "bold"))
        
        # =========================================================================
        # 5. FULL DETAILS VIEWER
        # =========================================================================
        frame_viewer = tk.LabelFrame(results_paned, 
                                    text=" 🔍 Full Details (Click row to view, Double-click to copy) ", 
                                    bg="#0a0a0a", fg="#00ffff", font=("Consolas", 10, "bold"),
                                    bd=2, relief=tk.GROOVE)
        results_paned.add(frame_viewer, minsize=150, height=250)
        
        self.viewer_info_label = tk.Label(frame_viewer, 
                                         text="👆 Select a row above to view full details...",
                                         bg="#1e1e1e", fg="#00ffff", 
                                         font=("Consolas", 10, "bold"), anchor="w",
                                         padx=10, pady=8)
        self.viewer_info_label.pack(fill=tk.X)
        
        viewer_container = tk.Frame(frame_viewer, bg="#0a0a0a")
        viewer_container.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        self.txt_viewer = tk.Text(viewer_container, wrap=tk.NONE, 
                                 bg="#1e1e1e", fg="#00ffff", 
                                 insertbackground="#00ffff", 
                                 font=("Consolas", 10), relief=tk.FLAT, bd=0,
                                 selectbackground="#333333", selectforeground="#00ffff",
                                 padx=10, pady=10)
        self.txt_viewer.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        scrollbar_viewer_v = ttk.Scrollbar(viewer_container, orient=tk.VERTICAL, 
                                          command=self.txt_viewer.yview)
        self.txt_viewer.configure(yscrollcommand=scrollbar_viewer_v.set)
        scrollbar_viewer_v.pack(side=tk.RIGHT, fill=tk.Y)
        
        scrollbar_viewer_h = ttk.Scrollbar(viewer_container, orient=tk.HORIZONTAL, 
                                          command=self.txt_viewer.xview)
        self.txt_viewer.configure(xscrollcommand=scrollbar_viewer_h.set)
        scrollbar_viewer_h.pack(side=tk.BOTTOM, fill=tk.X)
        
        viewer_btn_frame = tk.Frame(frame_viewer, bg="#0a0a0a")
        viewer_btn_frame.pack(fill=tk.X, padx=5, pady=8)
        
        viewer_btn_configs = [
            ("📋 Copy Banner", self.copy_selected_banner),
            ("📋 Copy All Details", self.copy_full_details),
            (" Copy Port:Service", self.copy_port_service),
            ("🔍 Refresh View", self.view_full_details),
            ("🗑️ Clear Viewer", self.clear_viewer),
        ]
        
        for text, command in viewer_btn_configs:
            tk.Button(viewer_btn_frame, text=text, command=command,
                     bg="#2d2d2d", fg="#00ff00", relief=tk.FLAT, 
                     font=("Consolas", 9, "bold"), padx=12, pady=5,
                     cursor="hand2").pack(side=tk.LEFT, padx=3)
        
        # =========================================================================
        # EVENT BINDINGS
        # =========================================================================
        self.tree.bind("<Double-1>", self.on_tree_double_click)
        self.tree.bind("<Button-3>", self.on_tree_right_click)
        self.tree.bind("<<TreeviewSelect>>", self.on_tree_select)
        
        self.context_menu = tk.Menu(self.parent, tearoff=0, 
                                   bg="#1e1e1e", fg="#00ff00",
                                   activebackground="#333333", 
                                   activeforeground="#00ffff",
                                   font=("Consolas", 9),
                                   relief=tk.FLAT, bd=1)
        self.context_menu.add_command(label="📋 Copy Banner", command=self.copy_selected_banner)
        self.context_menu.add_command(label="📋 Copy All Details", command=self.copy_full_details)
        self.context_menu.add_command(label="📋 Copy Port:Service", command=self.copy_port_service)
        self.context_menu.add_separator()
        self.context_menu.add_command(label=" View Full Details", command=self.view_full_details)
        self.context_menu.add_command(label="🗑️ Delete Selected", command=self.delete_selected)
    
    # =========================================================================
    # UTILITY METHODS
    # =========================================================================
    def browse_target_file(self):
        file_path = filedialog.askopenfilename(
            title="Select Target File",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        if file_path:
            self.entry_target_file.delete(0, tk.END)
            self.entry_target_file.insert(0, file_path)
    
    def enable_aggressive_mode(self):
        self.scan_type_vars['tcp_connect'].set(True)
        self.scan_type_vars['tcp_syn'].set(True)
        self.scan_type_vars['udp'].set(True)
        self.detect_service_var.set(True)
        self.detect_os_var.set(True)
        self.detect_vuln_var.set(True)
        self.ssl_analyze_var.set(True)
        self.http_enum_var.set(True)
        self.aggressive_var.set(True)
        self.timing_var.set("T4")
        self.version_intensity_var.set("9")
        messagebox.showinfo("Aggressive Mode", 
                           "Aggressive mode enabled!\n\n"
                           "✅ TCP Connect + SYN scan\n"
                           "✅ UDP scan\n"
                           "✅ Service detection (intensity 9)\n"
                           "✅ OS detection\n"
                           "✅ Vulnerability checks\n"
                           "✅ SSL/TLS analysis\n"
                           "✅ HTTP enumeration\n"
                           "✅ Timing: T4 (Fast)")
    
    # =========================================================================
    # EVENT HANDLERS
    # =========================================================================
    def on_tree_double_click(self, event):
        item = self.tree.selection()[0] if self.tree.selection() else None
        if item:
            self.copy_selected_banner()
    
    def on_tree_right_click(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            try:
                self.context_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.context_menu.grab_release()
    
    def on_tree_select(self, event):
        self.view_full_details()
    
    def view_full_details(self):
        item = self.tree.selection()[0] if self.tree.selection() else None
        if not item:
            return
        
        values = self.tree.item(item, 'values')
        if len(values) < 6:
            return
        
        port, protocol, status, service, version, banner = values[:6]
        
        full_data = None
        for res in self.all_results:
            if str(res.get('port')) == str(port) and res.get('protocol', 'tcp') == protocol.lower():
                full_data = res
                break
        
        detail_text = f"""
{'='*80}
PORT SCAN DETAILS
{'='*80}

📍 Port:       {port}/{protocol.lower()}
🔓 Status:     {status}
🔧 Service:    {service}
📦 Version:    {version if version else 'N/A'}

"""
        
        if full_data:
            if full_data.get('banner'):
                detail_text += f"""
{'='*80}
FULL BANNER:
{'='*80}
{full_data.get('banner', 'N/A')}

"""
            
            if full_data.get('ssl_info'):
                detail_text += f"""
{'='*80}
SSL/TLS INFORMATION:
{'='*80}
{full_data.get('ssl_info', 'N/A')}

"""
            
            if full_data.get('http_info'):
                detail_text += f"""
{'='*80}
HTTP INFORMATION:
{'='*80}
{full_data.get('http_info', 'N/A')}

"""
            
            if full_data.get('os_info'):
                detail_text += f"""
{'='*80}
OS DETECTION:
{'='*80}
{full_data.get('os_info', 'N/A')}

"""
            
            if full_data.get('vulns'):
                # Menggunakan modul vuln_scanner untuk format
                detail_text += format_vulnerabilities(full_data.get('vulns', []))
                detail_text += "\n"
        
        detail_text += f"""
{'='*80}
TIPS:
- Double-click → Copy banner
- Right-click → More options
- Export → Save all results (TXT/JSON/XML/HTML)
- Drag sash (divider) to resize panels
{'='*80}
"""
        
        self.txt_viewer.delete("1.0", tk.END)
        self.txt_viewer.insert(tk.END, detail_text)
        self.viewer_info_label.config(
            text=f"📍 Port {port}/{protocol.lower()} | 🔓 {status} | 🔧 {service}"
        )
    
    def copy_selected_banner(self):
        item = self.tree.selection()[0] if self.tree.selection() else None
        if item:
            values = self.tree.item(item, 'values')
            if len(values) >= 6:
                banner = values[5]
                self.parent.clipboard_clear()
                self.parent.clipboard_append(banner)
                messagebox.showinfo("✅ Copied", f"Banner copied:\n\n{banner[:200]}...")
    
    def copy_current_details(self):
        content = self.txt_viewer.get("1.0", tk.END).strip()
        if content:
            self.parent.clipboard_clear()
            self.parent.clipboard_append(content)
            messagebox.showinfo("✅ Copied", "Full details copied!")
    
    def copy_full_details(self):
        item = self.tree.selection()[0] if self.tree.selection() else None
        if item:
            values = self.tree.item(item, 'values')
            if len(values) >= 6:
                details = f"""Port: {values[0]}/{values[1]}
Status: {values[2]}
Service: {values[3]}
Version: {values[4]}
Banner: {values[5]}"""
                self.parent.clipboard_clear()
                self.parent.clipboard_append(details)
                messagebox.showinfo("✅ Copied", "All details copied!")
    
    def copy_port_service(self):
        item = self.tree.selection()[0] if self.tree.selection() else None
        if item:
            values = self.tree.item(item, 'values')
            if len(values) >= 4:
                text = f"{values[0]}/{values[1].lower()}"
                self.parent.clipboard_clear()
                self.parent.clipboard_append(text)
                messagebox.showinfo("✅ Copied", f"Copied: {text}")
    
    def delete_selected(self):
        item = self.tree.selection()[0] if self.tree.selection() else None
        if item:
            values = self.tree.item(item, 'values')
            port, protocol = values[0], values[1]
            self.tree.delete(item)
            self.all_results = [r for r in self.all_results 
                               if not (str(r.get('port')) == str(port) and 
                                      r.get('protocol', 'tcp') == protocol.lower())]
    
    def clear_viewer(self):
        self.txt_viewer.delete("1.0", tk.END)
        self.viewer_info_label.config(text="👆 Select a row above to view full details...")
    
    def clear_results(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.all_results = []
        self.clear_viewer()
        self.scan_stats = {
            'total_ports': 0, 'scanned_ports': 0, 'open_ports': 0,
            'start_time': None, 'elapsed': 0,
        }
        self.progress_var.set(0)
        self.lbl_stats.config(text="Ports: 0/0 | Open: 0 | Time: 00:00 | Speed: 0 ports/sec")
    
    # =========================================================================
    # TARGET PARSING
    # =========================================================================
    def parse_targets(self):
        targets = []
        
        target_file = self.entry_target_file.get().strip()
        if target_file and os.path.exists(target_file):
            try:
                with open(target_file, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith('#'):
                            targets.extend(self._parse_single_target(line))
            except Exception as e:
                messagebox.showerror("Error", f"Failed to read target file: {e}")
        
        target_input = self.entry_host.get().strip()
        if target_input:
            targets.extend(self._parse_single_target(target_input))
        
        return list(set(targets))
    
    def _parse_single_target(self, target):
        results = []
        
        try:
            if '/' in target:
                network = ipaddress.ip_network(target, strict=False)
                for ip in network.hosts():
                    results.append(str(ip))
            elif '-' in target and '.' in target:
                base = '.'.join(target.split('.')[:3])
                start, end = target.split('.')[-1].split('-')
                for i in range(int(start), int(end) + 1):
                    results.append(f"{base}.{i}")
            else:
                try:
                    ip = socket.gethostbyname(target)
                    results.append(ip)
                except:
                    results.append(target)
        except Exception as e:
            print(f"[!] Error parsing target {target}: {e}")
            results.append(target)
        
        return results
    
    # =========================================================================
    # HELPER METHODS
    # =========================================================================
    def get_timing_config(self):
        return get_timing_config(self.timing_var.get())
    
    def get_port_list(self):
        try:
            start_p = int(self.entry_start_port.get())
            end_p = int(self.entry_end_port.get())
        except:
            start_p, end_p = 1, 1024
        
        return get_port_list(self.port_preset_var.get(), start_p, end_p)

    # =========================================================================
    # SCANNING METHODS
    # =========================================================================
    def tcp_connect_scan(self, ip, port, timeout):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            s.close()
            return "OPEN" if result == 0 else "CLOSED"
        except:
            return "CLOSED"
    
    def syn_scan(self, ip, port, timeout):
        return self.tcp_connect_scan(ip, port, timeout)
    
    def udp_scan(self, ip, port, timeout):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(timeout)
            
            if port == 53:
                s.sendto(b"\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00", (ip, port))
            elif port == 161:
                s.sendto(b"\x30\x26\x02\x01\x01\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00", (ip, port))
            elif port == 123:
                s.sendto(b"\x1b" + 47 * b'\0', (ip, port))
            else:
                s.sendto(b"\x00", (ip, port))
            
            try:
                data, addr = s.recvfrom(1024)
                s.close()
                return "OPEN", data
            except socket.timeout:
                s.close()
                return "OPEN|FILTERED", None
        except:
            return "CLOSED", None
    
    def detect_service_version(self, ip, port, protocol, timeout, intensity=7):
        raw_banner = ""
        ssl_info = None
        http_info = None
        
        try:
            if protocol.lower() == 'tcp':
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(timeout + 1.0)
                s.connect((ip, port))
                
                if port in [443, 8443, 465, 993, 995] or self.ssl_analyze_var.get():
                    try:
                        context = ssl.create_default_context()
                        context.check_hostname = False
                        context.verify_mode = ssl.CERT_NONE
                        s = context.wrap_socket(s, server_hostname=ip)
                        
                        cert = s.getpeercert()
                        ssl_info = self._parse_ssl_cert(cert)
                    except:
                        pass
                
                probe = SERVICE_PROBES.get(port, b"\r\n")
                if probe:
                    s.sendall(probe)
                
                banner_bytes = b""
                s.settimeout(2.0)
                try:
                    while True:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        banner_bytes += chunk
                        if len(banner_bytes) > 8192:
                            break
                except socket.timeout:
                    pass
                
                s.close()
                
                raw_banner = banner_bytes.hex()
                banner = banner_bytes.decode("utf-8", errors="ignore").strip()
                
                if port in [80, 443, 8080, 8443] or self.http_enum_var.get():
                    http_info = self._analyze_http_response(banner, ip, port, timeout)
                
                service, version = self._parse_service_banner(banner, port, intensity)
                
                return service, version, banner, raw_banner, ssl_info, http_info
        
        except Exception as e:
            print(f"[!] Service detection error for {ip}:{port}: {e}")
        
        return "Unknown", "", "No Banner", raw_banner, ssl_info, http_info
    
    def _parse_ssl_cert(self, cert):
        if not cert:
            return None
        
        info = []
        
        subject = dict(x[0] for x in cert.get('subject', []))
        if subject:
            info.append(f"Subject: {subject.get('commonName', 'N/A')}")
        
        issuer = dict(x[0] for x in cert.get('issuer', []))
        if issuer:
            info.append(f"Issuer: {issuer.get('commonName', 'N/A')}")
        
        not_before = cert.get('notBefore', 'N/A')
        not_after = cert.get('notAfter', 'N/A')
        info.append(f"Valid: {not_before} to {not_after}")
        
        version = cert.get('version', 'N/A')
        info.append(f"Version: {version}")
        
        serial = cert.get('serialNumber', 'N/A')
        info.append(f"Serial: {serial}")
        
        return "\n".join(info)
    
    def _analyze_http_response(self, banner, ip, port, timeout):
        info = []
        
        try:
            lines = banner.split('\r\n')
            
            if lines:
                info.append(f"Status: {lines[0]}")
            
            headers = {}
            for line in lines[1:]:
                if ':' in line:
                    key, value = line.split(':', 1)
                    headers[key.strip().lower()] = value.strip()
            
            if 'server' in headers:
                info.append(f"Server: {headers['server']}")
            
            if 'x-powered-by' in headers:
                info.append(f"Powered-By: {headers['x-powered-by']}")
            
            tech_stack = []
            
            if 'apache' in banner.lower(): tech_stack.append('Apache')
            if 'nginx' in banner.lower(): tech_stack.append('Nginx')
            if 'iis' in banner.lower() or 'microsoft-iis' in banner.lower(): tech_stack.append('IIS')
            if 'php' in banner.lower(): tech_stack.append('PHP')
            if 'asp.net' in banner.lower() or 'x-aspnet' in banner.lower(): tech_stack.append('ASP.NET')
            if 'express' in banner.lower(): tech_stack.append('Express.js')
            if 'django' in banner.lower(): tech_stack.append('Django')
            if 'rails' in banner.lower() or 'ruby on rails' in banner.lower(): tech_stack.append('Rails')
            
            if tech_stack:
                info.append(f"Tech Stack: {', '.join(tech_stack)}")
            
            if 'allow' in headers:
                info.append(f"Allowed Methods: {headers['allow']}")
            
            if 'set-cookie' in headers:
                info.append(f"Cookies: {headers['set-cookie'][:100]}...")
            
            security_headers = ['strict-transport-security', 'content-security-policy', 
                              'x-frame-options', 'x-content-type-options']
            missing = [h for h in security_headers if h not in headers]
            if missing:
                info.append(f"Missing Security Headers: {', '.join(missing)}")
        
        except Exception as e:
            info.append(f"Error analyzing HTTP: {e}")
        
        return "\n".join(info) if info else None
    
    def _parse_service_banner(self, banner, port, intensity):
        if not banner or banner == "No Banner":
            return get_service_for_port(port), ""
        
        service = get_service_for_port(port)
        version = ""
        
        patterns = SERVICE_VERSION_PATTERNS
        
        for pattern, svc_name in patterns:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                service = svc_name
                version = match.group(1)
                break
        
        return service, version
    
    # MODULAR OS DETECTION
    def detect_os(self, ip, port, timeout):
        """OS Detection using OSDetector module"""
        try:
            banner = ""
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(timeout)
                s.connect((ip, port))
                
                probe = SERVICE_PROBES.get(port, b"\r\n")
                if probe:
                    s.sendall(probe)
                
                banner_bytes = s.recv(1024)
                banner = banner_bytes.decode('utf-8', errors='ignore')
                s.close()
            except:
                pass
            
            os_info = detect_os(ip, port, banner)
            return format_os_output(os_info)
            
        except Exception as e:
            return f"OS Detection failed: {str(e)}"
    
    # MODULAR VULNERABILITY SCANNER
    def check_vulnerabilities(self, ip, port, service, version, banner):
        """Vulnerability scanning using VulnScanner module"""
        try:
            vulns = scan_vulnerabilities(ip, port, service, version, banner)
            return vulns
        except Exception as e:
            print(f"[!] Vulnerability check error: {e}")
            return []
    
    # =========================================================================
    # WORKER THREAD
    # =========================================================================
    def port_scan_worker(self, timeout, scan_options):
        """Enhanced worker thread with OS & Vuln detection"""
        while self.is_scanning:
            try:
                item = self.port_queue.get_nowait()
                target_ip, port, protocol = item
            except queue.Empty:
                break
            except ValueError:
                break
                
            try:
                result = {
                    'ip': target_ip,
                    'port': port,
                    'protocol': protocol,
                    'status': 'CLOSED',
                    'service': 'Unknown',
                    'version': '',
                    'banner': '',
                    'raw_banner': '',
                    'ssl_info': None,
                    'http_info': None,
                    'os_info': None,
                    'vulns': [],
                }
                
                if protocol == 'tcp':
                    if scan_options['tcp_connect']:
                        result['status'] = self.tcp_connect_scan(target_ip, port, timeout)
                    elif scan_options['tcp_syn']:
                        result['status'] = self.syn_scan(target_ip, port, timeout)
                
                elif protocol == 'udp':
                    if scan_options.get('udp', False):
                        status, data = self.udp_scan(target_ip, port, timeout)
                        result['status'] = status
                        if data:
                            result['raw_banner'] = data.hex()
                            result['banner'] = data.decode('utf-8', errors='ignore')
                
                if result['status'] in ['OPEN', 'OPEN|FILTERED']:
                    if scan_options['detect_service']:
                        intensity = int(self.version_intensity_var.get())
                        service, version, banner, raw_banner, ssl_info, http_info = \
                            self.detect_service_version(target_ip, port, protocol, timeout, intensity)
                        
                        result['service'] = service
                        result['version'] = version
                        result['banner'] = banner
                        result['raw_banner'] = raw_banner
                        result['ssl_info'] = ssl_info
                        result['http_info'] = http_info
                    
                    if scan_options['detect_os'] and port in [22, 80, 443, 21, 25]:
                        result['os_info'] = self.detect_os(target_ip, port, timeout)
                    
                    if scan_options['detect_vuln']:
                        result['vulns'] = self.check_vulnerabilities(
                            target_ip, port, result['service'], 
                            result['version'], result['banner']
                        )
                    
                    with self.print_lock:
                        self.scan_stats['open_ports'] += 1
                        self.parent.after(0, self.add_result_to_table, result)
                
                with self.print_lock:
                    self.scan_stats['scanned_ports'] += 1
                    self.parent.after(0, self.update_progress)
            
            except Exception as e:
                print(f"[!] Error scanning port {port}: {e}")
            finally:
                self.port_queue.task_done()
    
    def add_result_to_table(self, result):
        port = result['port']
        protocol = result['protocol']
        status = result['status']
        service = result['service']
        version = result['version']
        banner = result['banner']
        
        self.all_results.append(result)
        
        if status == 'OPEN':
            tag = 'open_udp' if protocol == 'udp' else 'open'
        elif 'FILTERED' in status:
            tag = 'filtered'
        else:
            tag = 'closed'
        
        if result.get('vulns'):
            tag = 'vuln'
        
        banner_display = banner.replace('\n', ' | ')[:150]
        
        self.tree.insert("", tk.END, values=(
            port, protocol.upper(), status, service, version, banner_display
        ), tags=(tag,))
    
    def update_progress(self):
        total = self.scan_stats['total_ports']
        scanned = self.scan_stats['scanned_ports']
        open_ports = self.scan_stats['open_ports']
        
        if total > 0:
            progress = (scanned / total) * 100
            self.progress_var.set(progress)
        
        if self.scan_stats['start_time']:
            elapsed = time.time() - self.scan_stats['start_time']
            self.scan_stats['elapsed'] = elapsed
            
            if elapsed > 0:
                speed = scanned / elapsed
            else:
                speed = 0
            
            minutes = int(elapsed // 60)
            seconds = int(elapsed % 60)
            time_str = f"{minutes:02d}:{seconds:02d}"
            
            self.lbl_stats.config(
                text=f"Ports: {scanned}/{total} | Open: {open_ports} | "
                     f"Time: {time_str} | Speed: {speed:.1f} ports/sec"
            )
    
    def monitor_scan_completion(self):
        if self.port_queue.empty() or not self.is_scanning:
            elapsed = self.scan_stats['elapsed']
            open_ports = self.scan_stats['open_ports']
            
            self.lbl_progress.config(
                text=f"✅ Scan Completed - {open_ports} open ports found in {elapsed:.1f}s", 
                fg="#00ff00"
            )
            self.reset_scan_buttons()
        else:
            self.parent.after(500, self.monitor_scan_completion)
    
    # =========================================================================
    # MAIN SCAN METHOD
    # =========================================================================
    def start_scan(self):
        targets = self.parse_targets()
        if not targets:
            messagebox.showwarning("Peringatan", "Target harus diisi!")
            return
        
        scan_options = {
            'tcp_connect': self.scan_type_vars['tcp_connect'].get(),
            'tcp_syn': self.scan_type_vars['tcp_syn'].get(),
            'udp': self.scan_type_vars['udp'].get(),
            'ack': self.scan_type_vars['ack'].get(),
            'fin': self.scan_type_vars['fin'].get(),
            'null': self.scan_type_vars['null'].get(),
            'xmas': self.scan_type_vars['xmas'].get(),
            'detect_service': self.detect_service_var.get() or self.aggressive_var.get(),
            'detect_os': self.detect_os_var.get() or self.aggressive_var.get(),
            'detect_vuln': self.detect_vuln_var.get() or self.aggressive_var.get(),
            'ssl_analyze': self.ssl_analyze_var.get() or self.aggressive_var.get(),
            'http_enum': self.http_enum_var.get() or self.aggressive_var.get(),
            'aggressive': self.aggressive_var.get(),
        }
        
        if not any([scan_options['tcp_connect'], scan_options['tcp_syn'], scan_options['udp']]):
            messagebox.showwarning("Peringatan", "Pilih minimal satu tipe scan!")
            return
        
        timing_config = self.get_timing_config()
        threads = timing_config['threads']
        timeout = timing_config['timeout']
        
        port_list = self.get_port_list()
        total_ports = len(port_list) * len(targets)
        
        self.scan_stats = {
            'total_ports': total_ports,
            'scanned_ports': 0,
            'open_ports': 0,
            'start_time': time.time(),
            'elapsed': 0,
        }
        
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.all_results = []
        self.clear_viewer()
        
        self.is_scanning = True
        self.btn_scan.config(state=tk.DISABLED)
        self.btn_stop.config(state=tk.NORMAL)
        
        self.lbl_progress.config(
            text=f"🔍 Scanning {len(targets)} target(s), {len(port_list)} ports each...", 
            fg="#ff8c00"
        )
        
        while not self.port_queue.empty():
            try:
                self.port_queue.get_nowait()
            except queue.Empty:
                break
        
        for target in targets:
            if scan_options['tcp_connect'] or scan_options['tcp_syn']:
                for port in port_list:
                    self.port_queue.put((target, port, 'tcp'))
            
            if scan_options['udp']:
                for port in port_list:
                    self.port_queue.put((target, port, 'udp'))
        
        for _ in range(threads):
            t = threading.Thread(
                target=self.port_scan_worker, 
                args=(timeout, scan_options)
            )
            t.daemon = True
            t.start()
        
        self.parent.after(500, self.monitor_scan_completion)
    
    def stop_scan(self):
        self.is_scanning = False
        while not self.port_queue.empty():
            try:
                self.port_queue.get_nowait()
                self.port_queue.task_done()
            except queue.Empty:
                break
        self.lbl_progress.config(text="⛔ Scan Stopped", fg="#888888")
        self.reset_scan_buttons()
    
    def reset_scan_buttons(self):
        self.is_scanning = False
        self.btn_scan.config(state=tk.NORMAL)
        self.btn_stop.config(state=tk.DISABLED)
    
    # =========================================================================
    # EXPORT METHODS
    # =========================================================================
    def export_results(self):
        """Export results menggunakan NmapExporter"""
        if not self.all_results:
            messagebox.showwarning("Export Gagal", "Tidak ada data untuk di-export!")
            return
        
        file_path = filedialog.asksaveasfilename(
            defaultextension=".xml",
            filetypes=[
                ("Nmap XML", "*.xml"),
                ("JSON", "*.json"),
                ("HTML Report", "*.html"),
                ("Text", "*.txt"),
                ("All Files", "*.*")
            ],
            title="Export Scan Results"
        )
        
        if not file_path:
            return
        
        try:
            NmapExporter.export(file_path, self.all_results, self.scan_stats, self.entry_host.get())
            messagebox.showinfo("Sukses", f"Results exported to:\n{file_path}")
        
        except Exception as e:
            messagebox.showerror("Error", f"Export failed: {str(e)}")


# Standalone test
if __name__ == "__main__":
    root = tk.Tk()
    root.title("Nmap Scanner - ULTRA POWERFUL EDITION")
    root.geometry("1400x900")
    root.configure(bg="#000000")
    scanner = NmapScanner(root)
    root.mainloop()