"""
Hash Verifier, Generator & Cracker Module
Features: Hash Identifier, Hash Generator, Wordlist Attack, Bruteforce/Permutation, Personalized Attack (Multi-Core CPU)
Supports: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, NTLM, Double MD5, bcrypt
"""

import hashlib
import itertools
import multiprocessing
import os
import re
import string
import threading
import time
import tkinter as tk
from concurrent.futures import ProcessPoolExecutor, as_completed
from tkinter import filedialog, messagebox, ttk

# ============================================================================
# BCRYPT IMPORT
# ============================================================================
try:
    import bcrypt
    BCRYPT_AVAILABLE = True
except ImportError:
    BCRYPT_AVAILABLE = False
    print("[!] Library 'bcrypt' tidak ditemukan. Fitur bcrypt tidak akan berjalan.")
    print("    Install dengan: pip install bcrypt")


# ============================================================================
# HASH FUNCTIONS MAP
# ============================================================================
def get_hash_func(hash_type):
    """Map hash type to hashlib function or custom logic"""
    if hash_type == "MD5": return lambda x: hashlib.md5(x).hexdigest()
    if hash_type == "MD5 (Upper)": return lambda x: hashlib.md5(x).hexdigest().upper()
    if hash_type == "Double MD5": return lambda x: hashlib.md5(hashlib.md5(x).hexdigest().encode('utf-8')).hexdigest()
    if hash_type == "SHA-1": return lambda x: hashlib.sha1(x).hexdigest()
    if hash_type == "SHA-224": return lambda x: hashlib.sha224(x).hexdigest()
    if hash_type == "SHA-256": return lambda x: hashlib.sha256(x).hexdigest()
    if hash_type == "SHA-384": return lambda x: hashlib.sha384(x).hexdigest()
    if hash_type == "SHA-512": return lambda x: hashlib.sha512(x).hexdigest()
    if hash_type == "NTLM": return lambda x: hashlib.new('md4', x.decode('utf-8', errors='ignore').encode('utf-16le')).hexdigest()
    return None

def generate_hash(plaintext, hash_type):
    """Generate hash from plaintext"""
    try:
        if hash_type == "bcrypt":
            if not BCRYPT_AVAILABLE: return "Error: bcrypt library missing"
            salt = bcrypt.gensalt()
            return bcrypt.hashpw(plaintext.encode('utf-8'), salt).decode('utf-8')
        
        hash_func = get_hash_func(hash_type)
        if not hash_func: return "Error: Unsupported hash type"
        
        return hash_func(plaintext.encode('utf-8', errors='ignore'))
    except Exception as e:
        return f"Error: {str(e)}"


# ============================================================================
# HASH IDENTIFIER LOGIC
# ============================================================================
def identify_hash(hash_str):
    """Detect hash type based on length and regex patterns"""
    hash_str = hash_str.strip()
    if not hash_str:
        return ["Empty Input"]
        
    results = []
    
    if re.match(r'^\$2[aby]\$\d{2}\$.{53}$', hash_str):
        results.append("bcrypt")
    elif re.match(r'^\$6\$.{1,16}\$.{86}$', hash_str):
        results.append("SHA-512 Crypt (Linux Shadow)")
    elif re.match(r'^\$5\$.{1,16}\$.{43}$', hash_str):
        results.append("SHA-256 Crypt (Linux Shadow)")
    elif re.match(r'^\$1\$.{8}\$.{22}$', hash_str):
        results.append("MD5 Crypt (Linux Shadow)")
    elif re.match(r'^\*[0-9a-fA-F]{40}$', hash_str):
        results.append("MySQL5")
    elif re.match(r'^[0-9a-fA-F]{32}$', hash_str):
        results.extend(["MD5", "NTLM (Possible)", "Double MD5 (Possible)"])
    elif re.match(r'^[0-9a-fA-F]{40}$', hash_str):
        results.append("SHA-1")
    elif re.match(r'^[0-9a-fA-F]{56}$', hash_str):
        results.append("SHA-224")
    elif re.match(r'^[0-9a-fA-F]{64}$', hash_str):
        results.append("SHA-256")
    elif re.match(r'^[0-9a-fA-F]{96}$', hash_str):
        results.append("SHA-384")
    elif re.match(r'^[0-9a-fA-F]{128}$', hash_str):
        results.append("SHA-512")
        
    if not results:
        results.append("Unknown / Unsupported Hash Type")
        
    return results


# ============================================================================
# PERSONALIZED WORDLIST GENERATOR (BARU!)
# ============================================================================
# ============================================================================
# PERSONALIZED WORDLIST GENERATOR (ENHANCED!)
# ============================================================================
def generate_single_field_variations(field_value, field_type, use_capitalization=True, 
                                      use_separators=True, use_years=True, 
                                      use_common_numbers=True):
    """
    Generate ALL variations from a SINGLE field (email only, phone only, name only, etc.)
    """
    variations = []
    if not field_value:
        return variations
    
    separators = ["", ".", "_", "@", "#", "-"] if use_separators else [""]
    
    def cap_var(word):
        if not use_capitalization:
            return [word.lower()]
        return [word.lower(), word.upper(), word.capitalize()]
    
    # Extract base tokens based on field type
    tokens = []
    if field_type == "name":
        tokens = re.findall(r'[a-zA-Z]+', field_value)
    elif field_type == "email":
        match = re.match(r'^([^@]+)@', field_value)
        if match:
            username = match.group(1)
            tokens = [username] + [p for p in re.split(r'[._-]', username) if p]
        else:
            tokens = [field_value]
    elif field_type == "birthdate":
        nums = re.findall(r'\d+', field_value)
        tokens = list(nums)
        if len(nums) >= 3:
            day, month, year = nums[0], nums[1], nums[2]
            if len(year) == 2: year = "19" + year if int(year) > 50 else "20" + year
            # DDMMYYYY variations
            tokens.append(f"{day.zfill(2)}{month.zfill(2)}{year}")
            tokens.append(f"{year}{month.zfill(2)}{day.zfill(2)}")
            tokens.append(f"{day.zfill(2)}{month.zfill(2)}{year[-2:]}")
            tokens.append(f"{year[-2:]}{month.zfill(2)}{day.zfill(2)}")
            tokens.append(f"{day.zfill(2)}.{month.zfill(2)}.{year}")
            tokens.append(f"{year}/{month.zfill(2)}/{day.zfill(2)}")
    elif field_type == "phone":
        clean = ''.join(re.findall(r'\d+', field_value))
        tokens = [clean]
        # Add suffixes (last N digits)
        for n in [4, 5, 6, 7, 8, 10]:
            if len(clean) >= n:
                tokens.append(clean[-n:])
        # Add prefixes (first N digits)
        for n in [3, 4]:
            if len(clean) >= n:
                tokens.append(clean[:n])
    elif field_type == "fav_numbers":
        tokens = re.findall(r'\d+', field_value)
    else:
        tokens = [field_value]
    
    tokens = [t for t in tokens if t]
    if not tokens:
        return variations
    
    # 1. Single token variations (with capitalization)
    for token in tokens:
        for var in cap_var(token):
            variations.append(var)
    
    # 2. Concatenated tokens (all tokens joined without separator)
    if len(tokens) > 1:
        joined = "".join(tokens)
        for var in cap_var(joined):
            variations.append(var)
        # With separators
        for sep in separators[1:]:  # skip empty
            joined_sep = sep.join(tokens)
            for var in cap_var(joined_sep):
                variations.append(var)
    
    # 3. Add year suffixes (very common in passwords!)
    if use_years:
        years = ["2020", "2021", "2022", "2023", "2024", "2025", "2026", "2027",
                 "20", "21", "22", "23", "24", "25", "26", "99", "00", "01", "12", "123"]
        for token in tokens:
            for year in years:
                for sep in ["", ".", "_"]:
                    variations.append(f"{token}{sep}{year}")
                    for var in cap_var(f"{token}{sep}{year}"):
                        variations.append(var)
    
    # 4. Add common number suffixes
    if use_common_numbers:
        common_nums = ["1", "12", "123", "1234", "000", "111", "666", "69", "007", 
                       "321", "01", "02", "99", "66", "77", "88", "001", "007"]
        for token in tokens:
            for num in common_nums:
                for sep in ["", ".", "_"]:
                    variations.append(f"{token}{sep}{num}")
                    for var in cap_var(f"{token}{sep}{num}"):
                        variations.append(var)
    
    # 5. Leet speak variations (common password trick!)
    leet_map = {'a': '4', 'e': '3', 'i': '1', 'o': '0', 's': '5', 't': '7', 'b': '8'}
    for token in tokens:
        if token.isalpha():
            leet_var = ""
            for c in token.lower():
                leet_var += leet_map.get(c, c)
            if leet_var != token.lower():
                variations.append(leet_var)
                variations.append(leet_var.upper())
    
    return variations


def generate_personalized_combinations(name, birthdate, fav_numbers, email, phone, 
                                       use_capitalization=True, use_separators=True, 
                                       use_years=True, use_common_numbers=True):
    """
    Generate password combinations based on personal information
    NOW INCLUDES: Single-field variations (email only, phone only, etc.)
    """
    seen = set()
    
    # =========================================================================
    # PHASE 1: Single-field variations (the new feature!)
    # =========================================================================
    fields = [
        (name, "name"),
        (birthdate, "birthdate"),
        (fav_numbers, "fav_numbers"),
        (email, "email"),
        (phone, "phone"),
    ]
    
    all_base_words = []  # Collect for phase 2
    
    for field_value, field_type in fields:
        if not field_value:
            continue
        
        variations = generate_single_field_variations(
            field_value, field_type,
            use_capitalization=use_capitalization,
            use_separators=use_separators,
            use_years=use_years,
            use_common_numbers=use_common_numbers
        )
        
        for var in variations:
            if var and var not in seen:
                seen.add(var)
                yield var
        
        # Collect base words for phase 2 (cross-field combinations)
        if field_type == "name":
            all_base_words.extend(re.findall(r'[a-zA-Z]+', field_value))
        elif field_type == "email":
            match = re.match(r'^([^@]+)@', field_value)
            if match:
                username = match.group(1)
                all_base_words.append(username)
                all_base_words.extend([p for p in re.split(r'[._-]', username) if p])
        elif field_type == "birthdate":
            nums = re.findall(r'\d+', field_value)
            all_base_words.extend(nums)
            if len(nums) >= 3:
                day, month, year = nums[0], nums[1], nums[2]
                if len(year) == 2: year = "19" + year if int(year) > 50 else "20" + year
                all_base_words.append(f"{day.zfill(2)}{month.zfill(2)}{year[-2:]}")
        elif field_type == "phone":
            clean = ''.join(re.findall(r'\d+', field_value))
            if clean:
                all_base_words.append(clean)
                if len(clean) >= 4: all_base_words.append(clean[-4:])
        elif field_type == "fav_numbers":
            all_base_words.extend(re.findall(r'\d+', field_value))
    
    # Remove duplicates
    all_base_words = list(set([w for w in all_base_words if w]))
    
    if len(all_base_words) < 2:
        return
    
    # =========================================================================
    # PHASE 2: Cross-field combinations (name + birthdate, email + phone, etc.)
    # =========================================================================
    separators = ["", ".", "_", "@", "#", "-"] if use_separators else [""]
    
    def cap_var(word):
        if not use_capitalization:
            return [word.lower()]
        return [word.lower(), word.upper(), word.capitalize()]
    
    # Two-word combinations
    for w1, w2 in itertools.permutations(all_base_words, 2):
        for sep in separators:
            combined = f"{w1}{sep}{w2}"
            for var in cap_var(combined):
                if var not in seen:
                    seen.add(var)
                    yield var
    
    # Three-word combinations (limited to avoid explosion)
    if len(all_base_words) >= 3:
        for w1, w2, w3 in itertools.permutations(all_base_words[:6], 3):  # limit to 6 words
            for sep in ["", "_", "."]:
                combined = f"{w1}{sep}{w2}{sep}{w3}"
                for var in cap_var(combined):
                    if var not in seen:
                        seen.add(var)
                        yield var
# ============================================================================
# MULTIPROCESSING WORKERS (CPU Core Utilization)
# ============================================================================
def wordlist_worker(args):
    """Worker for wordlist attack"""
    words, hash_type, target_hash = args
    
    if hash_type == "bcrypt":
        if not BCRYPT_AVAILABLE: return "ERROR_BCRYPT_MISSING"
        target_hash_bytes = target_hash.encode('utf-8')
        for word in words:
            try:
                if bcrypt.checkpw(word.encode('utf-8'), target_hash_bytes):
                    return word
            except Exception:
                continue
        return None

    hash_func = get_hash_func(hash_type)
    if not hash_func: return None
    
    target_lower = target_hash.lower()
    for word in words:
        try:
            h = hash_func(word.encode('utf-8', errors='ignore'))
            if h.lower() == target_lower:
                return word
        except Exception:
            continue
    return None

def bruteforce_worker(args):
    """Worker for permutation/bruteforce attack"""
    combinations, hash_type, target_hash = args
    
    if hash_type == "bcrypt":
        if not BCRYPT_AVAILABLE: return "ERROR_BCRYPT_MISSING"
        target_hash_bytes = target_hash.encode('utf-8')
        for combo in combinations:
            word = "".join(combo)
            try:
                if bcrypt.checkpw(word.encode('utf-8'), target_hash_bytes):
                    return word
            except Exception:
                continue
        return None

    hash_func = get_hash_func(hash_type)
    if not hash_func: return None
    
    target_lower = target_hash.lower()
    for combo in combinations:
        word = "".join(combo)
        try:
            h = hash_func(word.encode('utf-8', errors='ignore'))
            if h.lower() == target_lower:
                return word
        except Exception:
            continue
    return None


# ============================================================================
# HASH TOOL GUI
# ============================================================================
class HashTool:
    def __init__(self, parent):
        self.parent = parent
        self.is_running = False
        self.stop_event = threading.Event()
        self.build_ui()

    def build_ui(self):
        self.notebook = ttk.Notebook(self.parent)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        self.tab_id = tk.Frame(self.notebook, bg="#000000")
        self.notebook.add(self.tab_id, text=" Hash Identifier ")
        self.build_identifier_tab()
        
        self.tab_gen = tk.Frame(self.notebook, bg="#000000")
        self.notebook.add(self.tab_gen, text=" Hash Generator ")
        self.build_generator_tab()
        
        self.tab_crack = tk.Frame(self.notebook, bg="#000000")
        self.notebook.add(self.tab_crack, text=" Hash Cracker ")
        self.build_cracker_tab()

    def build_identifier_tab(self):
        frame = tk.Frame(self.tab_id, bg="#000000")
        frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        tk.Label(frame, text="Enter Hash to Identify:", font=("Consolas", 12, "bold"), 
                 bg="#000000", fg="#00ff00").pack(anchor="w", pady=(0, 5))
                 
        self.txt_hash_input = tk.Text(frame, height=5, bg="#0a0a0a", fg="#00ff00", 
                                      insertbackground="#00ff00", font=("Consolas", 10), relief=tk.FLAT)
        self.txt_hash_input.pack(fill=tk.X, pady=(0, 10))
        
        btn_identify = tk.Button(frame, text="🔍 Identify Hash Type", command=self.run_identify,
                                 bg="#1e1e1e", fg="#00ff00", activebackground="#333333", 
                                 font=("Consolas", 10, "bold"), relief=tk.FLAT, cursor="hand2")
        btn_identify.pack(pady=5)
        
        tk.Label(frame, text="Detection Results:", font=("Consolas", 12, "bold"), 
                 bg="#000000", fg="#00ffff").pack(anchor="w", pady=(20, 5))
                 
        self.txt_id_result = tk.Text(frame, height=10, bg="#0a0a0a", fg="#00ffff", 
                                     font=("Consolas", 10), relief=tk.FLAT, state=tk.DISABLED)
        self.txt_id_result.pack(fill=tk.BOTH, expand=True)

    def run_identify(self):
        hash_str = self.txt_hash_input.get("1.0", tk.END).strip()
        results = identify_hash(hash_str)
        
        self.txt_id_result.config(state=tk.NORMAL)
        self.txt_id_result.delete("1.0", tk.END)
        for res in results:
            self.txt_id_result.insert(tk.END, f"• {res}\n")
        self.txt_id_result.config(state=tk.DISABLED)

    def build_generator_tab(self):
        frame = tk.Frame(self.tab_gen, bg="#000000")
        frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        tk.Label(frame, text="Enter Plaintext to Hash:", font=("Consolas", 12, "bold"), 
                 bg="#000000", fg="#00ff00").pack(anchor="w", pady=(0, 5))
                 
        self.txt_gen_input = tk.Text(frame, height=3, bg="#0a0a0a", fg="#00ff00", 
                                     insertbackground="#00ff00", font=("Consolas", 10), relief=tk.FLAT)
        self.txt_gen_input.pack(fill=tk.X, pady=(0, 10))
        
        ctrl_frame = tk.Frame(frame, bg="#000000")
        ctrl_frame.pack(fill=tk.X, pady=5)
        
        tk.Label(ctrl_frame, text="Hash Type:", bg="#000000", fg="#00ff00", 
                 font=("Consolas", 10, "bold")).pack(side=tk.LEFT, padx=5)
                 
        self.combo_gen_type = ttk.Combobox(ctrl_frame, values=[
            "MD5", "MD5 (Upper)", "Double MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "NTLM", "bcrypt"
        ], state="readonly", width=15)
        self.combo_gen_type.set("MD5")
        self.combo_gen_type.pack(side=tk.LEFT, padx=5)
        
        btn_gen = tk.Button(ctrl_frame, text="🔨 Generate", command=self.run_generate,
                            bg="#1e1e1e", fg="#00ff00", activebackground="#333333", 
                            font=("Consolas", 10, "bold"), relief=tk.FLAT, cursor="hand2")
        btn_gen.pack(side=tk.LEFT, padx=5)
        
        btn_gen_all = tk.Button(ctrl_frame, text="🔨 Generate ALL", command=self.run_generate_all,
                                bg="#006400", fg="white", activebackground="#008000", 
                                font=("Consolas", 10, "bold"), relief=tk.FLAT, cursor="hand2")
        btn_gen_all.pack(side=tk.LEFT, padx=5)
        
        tk.Label(frame, text="Generated Hash(es):", font=("Consolas", 12, "bold"), 
                 bg="#000000", fg="#00ffff").pack(anchor="w", pady=(20, 5))
                 
        self.txt_gen_result = tk.Text(frame, height=15, bg="#0a0a0a", fg="#00ffff", 
                                      font=("Consolas", 10), relief=tk.FLAT)
        self.txt_gen_result.pack(fill=tk.BOTH, expand=True)
        
        btn_copy = tk.Button(frame, text="📋 Copy to Clipboard", command=self.copy_gen_result,
                             bg="#1e1e1e", fg="#00ffff", activebackground="#333333", 
                             font=("Consolas", 9, "bold"), relief=tk.FLAT, cursor="hand2")
        btn_copy.pack(pady=5)

    def run_generate(self):
        plaintext = self.txt_gen_input.get("1.0", tk.END).strip()
        hash_type = self.combo_gen_type.get()
        
        if not plaintext:
            messagebox.showwarning("Warning", "Plaintext is required!")
            return
            
        if hash_type == "bcrypt" and not BCRYPT_AVAILABLE:
            messagebox.showerror("Error", "Library 'bcrypt' belum terinstall!")
            return
            
        result = generate_hash(plaintext, hash_type)
        
        self.txt_gen_result.delete("1.0", tk.END)
        self.txt_gen_result.insert(tk.END, f"[{hash_type}]\n{result}\n")

    def run_generate_all(self):
        plaintext = self.txt_gen_input.get("1.0", tk.END).strip()
        if not plaintext:
            messagebox.showwarning("Warning", "Plaintext is required!")
            return
            
        self.txt_gen_result.delete("1.0", tk.END)
        types = ["MD5", "MD5 (Upper)", "Double MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "NTLM"]
        if BCRYPT_AVAILABLE: types.append("bcrypt")
        
        for t in types:
            res = generate_hash(plaintext, t)
            self.txt_gen_result.insert(tk.END, f"[{t}]\n{res}\n\n")

    def copy_gen_result(self):
        content = self.txt_gen_result.get("1.0", tk.END).strip()
        if content:
            self.parent.clipboard_clear()
            self.parent.clipboard_append(content)
            messagebox.showinfo("Copied", "Hash copied to clipboard!")

    def build_cracker_tab(self):
        main_frame = tk.Frame(self.tab_crack, bg="#000000")
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        left_frame = tk.LabelFrame(main_frame, text=" Configuration ", bg="#000000", fg="#00ff00",
                                   font=("Consolas", 10, "bold"), bd=2, relief=tk.GROOVE)
        left_frame.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 5))
        
        tk.Label(left_frame, text="Target Hash:", bg="#000000", fg="#00ff00", 
                 font=("Consolas", 9, "bold")).pack(anchor="w", padx=10, pady=(10, 2))
        self.entry_target_hash = tk.Entry(left_frame, bg="#0a0a0a", fg="#00ff00", 
                                          insertbackground="#00ff00", font=("Consolas", 9), relief=tk.FLAT)
        self.entry_target_hash.pack(fill=tk.X, padx=10, ipady=3)
        
        tk.Label(left_frame, text="Hash Type:", bg="#000000", fg="#00ff00", 
                 font=("Consolas", 9, "bold")).pack(anchor="w", padx=10, pady=(10, 2))
        self.combo_hash_type = ttk.Combobox(left_frame, values=[
            "MD5", "MD5 (Upper)", "Double MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "NTLM", "bcrypt"
        ], state="readonly")
        self.combo_hash_type.set("MD5")
        self.combo_hash_type.pack(fill=tk.X, padx=10)
        
        tk.Label(left_frame, text="Attack Mode:", bg="#000000", fg="#00ff00", 
                 font=("Consolas", 9, "bold")).pack(anchor="w", padx=10, pady=(10, 2))
        
        self.attack_mode = tk.StringVar(value="wordlist")
        tk.Radiobutton(left_frame, text="Wordlist (Dictionary)", variable=self.attack_mode, 
                       value="wordlist", bg="#000000", fg="#00ff00", selectcolor="#0a0a0a",
                       activebackground="#000000", activeforeground="#00ff00",
                       command=self.toggle_attack_mode, font=("Consolas", 9)).pack(anchor="w", padx=10)
                       
        tk.Radiobutton(left_frame, text="Permutation (Bruteforce)", variable=self.attack_mode, 
                       value="bruteforce", bg="#000000", fg="#00ff00", selectcolor="#0a0a0a",
                       activebackground="#000000", activeforeground="#00ff00",
                       command=self.toggle_attack_mode, font=("Consolas", 9)).pack(anchor="w", padx=10)
        
        # ✅ BARU: Personalized Attack Mode
        tk.Radiobutton(left_frame, text="🎯 Personalized (Sample-based)", variable=self.attack_mode, 
                       value="personalized", bg="#000000", fg="#ff8c00", selectcolor="#0a0a0a",
                       activebackground="#000000", activeforeground="#ff8c00",
                       command=self.toggle_attack_mode, font=("Consolas", 9, "bold")).pack(anchor="w", padx=10)
        
        # Wordlist Frame
        self.frame_wordlist = tk.Frame(left_frame, bg="#000000")
        self.frame_wordlist.pack(fill=tk.X, padx=10, pady=5)
        tk.Label(self.frame_wordlist, text="Wordlist File:", bg="#000000", fg="#00ff00", 
                 font=("Consolas", 8)).pack(anchor="w")
        self.entry_wordlist = tk.Entry(self.frame_wordlist, bg="#0a0a0a", fg="#00ff00", 
                                       font=("Consolas", 8), relief=tk.FLAT)
        self.entry_wordlist.pack(fill=tk.X, ipady=2)
        btn_browse = tk.Button(self.frame_wordlist, text="Browse", command=self.browse_wordlist,
                               bg="#1e1e1e", fg="#00ff00", relief=tk.FLAT, font=("Consolas", 8))
        btn_browse.pack(fill=tk.X, pady=2)
        
        # Bruteforce Frame
        self.frame_bruteforce = tk.Frame(left_frame, bg="#000000")
        
        tk.Label(self.frame_bruteforce, text="Charset:", bg="#000000", fg="#00ff00", 
                 font=("Consolas", 8)).pack(anchor="w")
        self.var_lower = tk.BooleanVar(value=True)
        self.var_upper = tk.BooleanVar(value=False)
        self.var_digits = tk.BooleanVar(value=True)
        self.var_symbols = tk.BooleanVar(value=False)
        
        tk.Checkbutton(self.frame_bruteforce, text="Lowercase (a-z)", variable=self.var_lower,
                       bg="#000000", fg="#00ff00", selectcolor="#0a0a0a", activebackground="#000000",
                       activeforeground="#00ff00", font=("Consolas", 8)).pack(anchor="w")
        tk.Checkbutton(self.frame_bruteforce, text="Uppercase (A-Z)", variable=self.var_upper,
                       bg="#000000", fg="#00ff00", selectcolor="#0a0a0a", activebackground="#000000",
                       activeforeground="#00ff00", font=("Consolas", 8)).pack(anchor="w")
        tk.Checkbutton(self.frame_bruteforce, text="Digits (0-9)", variable=self.var_digits,
                       bg="#000000", fg="#00ff00", selectcolor="#0a0a0a", activebackground="#000000",
                       activeforeground="#00ff00", font=("Consolas", 8)).pack(anchor="w")
        tk.Checkbutton(self.frame_bruteforce, text="Symbols (!@#...)", variable=self.var_symbols,
                       bg="#000000", fg="#00ff00", selectcolor="#0a0a0a", activebackground="#000000",
                       activeforeground="#00ff00", font=("Consolas", 8)).pack(anchor="w")
                       
        len_frame = tk.Frame(self.frame_bruteforce, bg="#000000")
        len_frame.pack(fill=tk.X, pady=5)
        tk.Label(len_frame, text="Min Len:", bg="#000000", fg="#00ff00", font=("Consolas", 8)).pack(side=tk.LEFT)
        self.spin_min = tk.Spinbox(len_frame, from_=1, to=10, width=3, bg="#0a0a0a", fg="#00ff00", 
                                   buttonbackground="#1e1e1e", font=("Consolas", 8))
        self.spin_min.pack(side=tk.LEFT, padx=5)
        tk.Label(len_frame, text="Max Len:", bg="#000000", fg="#00ff00", font=("Consolas", 8)).pack(side=tk.LEFT)
        self.spin_max = tk.Spinbox(len_frame, from_=1, to=10, width=3, bg="#0a0a0a", fg="#00ff00", 
                                   buttonbackground="#1e1e1e", font=("Consolas", 8))
        self.spin_max.pack(side=tk.LEFT, padx=5)
        self.spin_max.delete(0, tk.END)
        self.spin_max.insert(0, "4")
        
        # ✅ BARU: Personalized Frame
        self.frame_personalized = tk.Frame(left_frame, bg="#000000")
        
        tk.Label(self.frame_personalized, text="🎯 Target Information:", bg="#000000", fg="#ff8c00", 
                 font=("Consolas", 9, "bold")).pack(anchor="w", pady=(5, 2))
        
        tk.Label(self.frame_personalized, text="Full Name:", bg="#000000", fg="#00ff00", 
                 font=("Consolas", 8)).pack(anchor="w")
        self.entry_name = tk.Entry(self.frame_personalized, bg="#0a0a0a", fg="#00ff00", 
                                   font=("Consolas", 8), relief=tk.FLAT)
        self.entry_name.pack(fill=tk.X, ipady=2, pady=2)
        self.entry_name.insert(0, "John Doe")
        
        tk.Label(self.frame_personalized, text="Birthdate (DD/MM/YYYY):", bg="#000000", fg="#00ff00", 
                 font=("Consolas", 8)).pack(anchor="w")
        self.entry_birthdate = tk.Entry(self.frame_personalized, bg="#0a0a0a", fg="#00ff00", 
                                        font=("Consolas", 8), relief=tk.FLAT)
        self.entry_birthdate.pack(fill=tk.X, ipady=2, pady=2)
        self.entry_birthdate.insert(0, "15/06/1995")
        
        tk.Label(self.frame_personalized, text="Favorite Numbers:", bg="#000000", fg="#00ff00", 
                 font=("Consolas", 8)).pack(anchor="w")
        self.entry_fav_numbers = tk.Entry(self.frame_personalized, bg="#0a0a0a", fg="#00ff00", 
                                          font=("Consolas", 8), relief=tk.FLAT)
        self.entry_fav_numbers.pack(fill=tk.X, ipady=2, pady=2)
        self.entry_fav_numbers.insert(0, "7, 13, 42")
        
        tk.Label(self.frame_personalized, text="Email:", bg="#000000", fg="#00ff00", 
                 font=("Consolas", 8)).pack(anchor="w")
        self.entry_email = tk.Entry(self.frame_personalized, bg="#0a0a0a", fg="#00ff00", 
                                    font=("Consolas", 8), relief=tk.FLAT)
        self.entry_email.pack(fill=tk.X, ipady=2, pady=2)
        self.entry_email.insert(0, "johndoe@gmail.com")
        
        tk.Label(self.frame_personalized, text="Phone Number:", bg="#000000", fg="#00ff00", 
                 font=("Consolas", 8)).pack(anchor="w")
        self.entry_phone = tk.Entry(self.frame_personalized, bg="#0a0a0a", fg="#00ff00", 
                                    font=("Consolas", 8), relief=tk.FLAT)
        self.entry_phone.pack(fill=tk.X, ipady=2, pady=2)
        self.entry_phone.insert(0, "+6281234567890")
        
        # Options
        tk.Label(self.frame_personalized, text="Generation Options:", bg="#000000", fg="#00ffff", 
                 font=("Consolas", 8, "bold")).pack(anchor="w", pady=(10, 2))
        
        self.var_capitalization = tk.BooleanVar(value=True)
        tk.Checkbutton(self.frame_personalized, text="Capitalization variations", variable=self.var_capitalization,
                       bg="#000000", fg="#00ff00", selectcolor="#0a0a0a", activebackground="#000000",
                       activeforeground="#00ff00", font=("Consolas", 8)).pack(anchor="w")
        
        self.var_separators = tk.BooleanVar(value=True)
        tk.Checkbutton(self.frame_personalized, text="Add separators (._@#-)", variable=self.var_separators,
                       bg="#000000", fg="#00ff00", selectcolor="#0a0a0a", activebackground="#000000",
                       activeforeground="#00ff00", font=("Consolas", 8)).pack(anchor="w")
        
        self.var_years = tk.BooleanVar(value=True)
        tk.Checkbutton(self.frame_personalized, text="Add year suffixes (2020-2026)", variable=self.var_years,
                       bg="#000000", fg="#00ff00", selectcolor="#0a0a0a", activebackground="#000000",
                       activeforeground="#00ff00", font=("Consolas", 8)).pack(anchor="w")
        
        self.var_common_numbers = tk.BooleanVar(value=True)
        tk.Checkbutton(self.frame_personalized, text="Add common numbers (123, 000)", variable=self.var_common_numbers,
                       bg="#000000", fg="#00ff00", selectcolor="#0a0a0a", activebackground="#000000",
                       activeforeground="#00ff00", font=("Consolas", 8)).pack(anchor="w")
        
        # Performance
        tk.Label(left_frame, text="CPU Cores (Workers):", bg="#000000", fg="#00ff00", 
                 font=("Consolas", 9, "bold")).pack(anchor="w", padx=10, pady=(10, 2))
        self.spin_workers = tk.Spinbox(left_frame, from_=1, to=multiprocessing.cpu_count(), width=5,
                                       bg="#0a0a0a", fg="#00ff00", buttonbackground="#1e1e1e", 
                                       font=("Consolas", 9))
        self.spin_workers.delete(0, tk.END)
        self.spin_workers.insert(0, str(multiprocessing.cpu_count()))
        self.spin_workers.pack(fill=tk.X, padx=10)
        
        btn_frame = tk.Frame(left_frame, bg="#000000")
        btn_frame.pack(fill=tk.X, padx=10, pady=20)
        
        self.btn_start = tk.Button(btn_frame, text="🚀 Start Cracking", command=self.start_crack,
                                   bg="#8b0000", fg="white", activebackground="#b22222",
                                   font=("Consolas", 10, "bold"), relief=tk.FLAT, cursor="hand2")
        self.btn_start.pack(fill=tk.X, ipady=5)
        
        self.btn_stop = tk.Button(btn_frame, text="⛔ Stop", command=self.stop_crack, state=tk.DISABLED,
                                  bg="#333333", fg="white", activebackground="#555555",
                                  font=("Consolas", 10, "bold"), relief=tk.FLAT)
        self.btn_stop.pack(fill=tk.X, ipady=5, pady=(5, 0))
        
        right_frame = tk.Frame(main_frame, bg="#000000")
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        
        prog_frame = tk.LabelFrame(right_frame, text=" Progress & Statistics ", bg="#000000", fg="#00ffff",
                                   font=("Consolas", 10, "bold"), bd=2, relief=tk.GROOVE)
        prog_frame.pack(fill=tk.X, pady=(0, 5))
        
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(prog_frame, variable=self.progress_var, maximum=100)
        self.progress_bar.pack(fill=tk.X, padx=10, pady=10)
        
        self.lbl_status = tk.Label(prog_frame, text="Status: Idle", bg="#000000", fg="#00ff00", 
                                   font=("Consolas", 9, "bold"), anchor="w")
        self.lbl_status.pack(fill=tk.X, padx=10)
        
        self.lbl_stats = tk.Label(prog_frame, text="Speed: 0 H/s | Tried: 0 | Time: 0s", 
                                  bg="#000000", fg="#00ffff", font=("Consolas", 9), anchor="w")
        self.lbl_stats.pack(fill=tk.X, padx=10, pady=(0, 10))
        
        res_frame = tk.LabelFrame(right_frame, text=" Cracking Result ", bg="#000000", fg="#00ff00",
                                  font=("Consolas", 10, "bold"), bd=2, relief=tk.GROOVE)
        res_frame.pack(fill=tk.BOTH, expand=True)
        
        self.txt_result = tk.Text(res_frame, bg="#0a0a0a", fg="#00ff00", font=("Consolas", 10), 
                                  relief=tk.FLAT, state=tk.DISABLED)
        self.txt_result.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        self.toggle_attack_mode()

    def toggle_attack_mode(self):
        self.frame_wordlist.pack_forget()
        self.frame_bruteforce.pack_forget()
        self.frame_personalized.pack_forget()
        
        mode = self.attack_mode.get()
        if mode == "wordlist":
            self.frame_wordlist.pack(fill=tk.X, padx=10, pady=5)
        elif mode == "bruteforce":
            self.frame_bruteforce.pack(fill=tk.X, padx=10, pady=5)
        elif mode == "personalized":
            self.frame_personalized.pack(fill=tk.X, padx=10, pady=5)

    def browse_wordlist(self):
        path = filedialog.askopenfilename(title="Select Wordlist", filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if path:
            self.entry_wordlist.delete(0, tk.END)
            self.entry_wordlist.insert(0, path)

    def start_crack(self):
        target_hash = self.entry_target_hash.get().strip()
        hash_type = self.combo_hash_type.get()
        
        if not target_hash:
            messagebox.showwarning("Warning", "Target Hash is required!")
            return

        if hash_type == "bcrypt" and not BCRYPT_AVAILABLE:
            messagebox.showerror("Error", "Library 'bcrypt' belum terinstall!\n\nSilakan jalankan perintah ini di terminal:\npip install bcrypt")
            return
            
        self.is_running = True
        self.stop_event.clear()
        self.btn_start.config(state=tk.DISABLED)
        self.btn_stop.config(state=tk.NORMAL)
        self.progress_var.set(0)
        self.txt_result.config(state=tk.NORMAL)
        self.txt_result.delete("1.0", tk.END)
        self.txt_result.config(state=tk.DISABLED)
        
        mode = self.attack_mode.get()
        if mode == "wordlist":
            wordlist_path = self.entry_wordlist.get().strip()
            if not wordlist_path or not os.path.exists(wordlist_path):
                messagebox.showerror("Error", "Wordlist file not found!")
                self.reset_ui()
                return
            threading.Thread(target=self.crack_wordlist, args=(target_hash, hash_type, wordlist_path), daemon=True).start()
        elif mode == "bruteforce":
            threading.Thread(target=self.crack_bruteforce, args=(target_hash, hash_type), daemon=True).start()
        elif mode == "personalized":
            threading.Thread(target=self.crack_personalized, args=(target_hash, hash_type), daemon=True).start()

    def stop_crack(self):
        self.is_running = False
        self.stop_event.set()
        self.lbl_status.config(text="Status: Stopping...")

    def reset_ui(self):
        self.is_running = False
        self.btn_start.config(state=tk.NORMAL)
        self.btn_stop.config(state=tk.DISABLED)

    def crack_wordlist(self, target_hash, hash_type, wordlist_path):
        workers = int(self.spin_workers.get())
        batch_size = 100 if hash_type == "bcrypt" else 10000 
        
        self.lbl_status.config(text="Status: Reading wordlist...")
        try:
            with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
                total_lines = sum(1 for _ in f)
        except Exception as e:
            self.parent.after(0, self.finish_crack, f"Error reading file: {e}")
            return
            
        self.lbl_status.config(text=f"Status: Cracking with {workers} CPU cores...")
        start_time = time.time()
        tried = 0
        found = None
        
        with ProcessPoolExecutor(max_workers=workers) as executor:
            with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
                batch = []
                for line in f:
                    if not self.is_running: break
                    batch.append(line.strip())
                    if len(batch) >= batch_size:
                        sub_batches = [batch[i::workers] for i in range(workers)]
                        args_list = [(sb, hash_type, target_hash) for sb in sub_batches]
                        
                        futures = [executor.submit(wordlist_worker, arg) for arg in args_list]
                        for future in as_completed(futures):
                            res = future.result()
                            if res:
                                if res == "ERROR_BCRYPT_MISSING":
                                    self.parent.after(0, lambda: messagebox.showerror("Error", "Bcrypt library missing!"))
                                    self.is_running = False
                                    self.reset_ui()
                                    return
                                found = res
                                for f in futures: f.cancel()
                                break
                                
                        tried += len(batch)
                        batch = []
                        
                        elapsed = time.time() - start_time
                        speed = tried / elapsed if elapsed > 0 else 0
                        progress = (tried / total_lines) * 100 if total_lines > 0 else 0
                        
                        self.parent.after(0, self.update_ui, progress, speed, tried, elapsed, found)
                        if found: break
                
                if not found and batch and self.is_running:
                    sub_batches = [batch[i::workers] for i in range(workers)]
                    args_list = [(sb, hash_type, target_hash) for sb in sub_batches]
                    futures = [executor.submit(wordlist_worker, arg) for arg in args_list]
                    for future in as_completed(futures):
                        res = future.result()
                        if res:
                            if res == "ERROR_BCRYPT_MISSING":
                                self.parent.after(0, lambda: messagebox.showerror("Error", "Bcrypt library missing!"))
                                self.is_running = False
                                self.reset_ui()
                                return
                            found = res
                            for f in futures: f.cancel()
                            break
                    tried += len(batch)
                    elapsed = time.time() - start_time
                    speed = tried / elapsed if elapsed > 0 else 0
                    progress = 100
                    self.parent.after(0, self.update_ui, progress, speed, tried, elapsed, found)

        if self.is_running:
            self.parent.after(0, self.finish_crack, "Wordlist exhausted. Hash not found.")
        else:
            self.parent.after(0, self.finish_crack, "Stopped by user.")

    def crack_bruteforce(self, target_hash, hash_type):
        workers = int(self.spin_workers.get())
        
        charset = ""
        if self.var_lower.get(): charset += string.ascii_lowercase
        if self.var_upper.get(): charset += string.ascii_uppercase
        if self.var_digits.get(): charset += string.digits
        if self.var_symbols.get(): charset += string.punctuation
        
        if not charset:
            self.parent.after(0, lambda: messagebox.showerror("Error", "Please select at least one charset!"))
            self.reset_ui()
            return
            
        min_len = int(self.spin_min.get())
        max_len = int(self.spin_max.get())
        
        if min_len > max_len:
            self.parent.after(0, lambda: messagebox.showerror("Error", "Min length cannot be greater than Max length!"))
            self.reset_ui()
            return
            
        total_combos = sum(len(charset) ** i for i in range(min_len, max_len + 1))
        
        self.lbl_status.config(text=f"Status: Generating permutations... (Total: {total_combos:,})")
        start_time = time.time()
        tried = 0
        found = None
        
        chunk_size = 50 if hash_type == "bcrypt" else 50000 
        
        with ProcessPoolExecutor(max_workers=workers) as executor:
            for length in range(min_len, max_len + 1):
                if not self.is_running: break
                
                chunk = []
                
                for combo in itertools.product(charset, repeat=length):
                    if not self.is_running: break
                    chunk.append(combo)
                    if len(chunk) >= chunk_size:
                        sub_chunks = [chunk[i::workers] for i in range(workers)]
                        args_list = [(sc, hash_type, target_hash) for sc in sub_chunks]
                        
                        futures = [executor.submit(bruteforce_worker, arg) for arg in args_list]
                        for future in as_completed(futures):
                            res = future.result()
                            if res:
                                if res == "ERROR_BCRYPT_MISSING":
                                    self.parent.after(0, lambda: messagebox.showerror("Error", "Bcrypt library missing!"))
                                    self.is_running = False
                                    self.reset_ui()
                                    return
                                found = res
                                for f in futures: f.cancel()
                                break
                                
                        tried += len(chunk)
                        chunk = []
                        
                        elapsed = time.time() - start_time
                        speed = tried / elapsed if elapsed > 0 else 0
                        progress = (tried / total_combos) * 100 if total_combos > 0 else 0
                        
                        self.parent.after(0, self.update_ui, progress, speed, tried, elapsed, found)
                        if found: break
                
                if found: break
                
                if not found and chunk and self.is_running:
                    sub_chunks = [chunk[i::workers] for i in range(workers)]
                    args_list = [(sc, hash_type, target_hash) for sc in sub_chunks]
                    futures = [executor.submit(bruteforce_worker, arg) for arg in args_list]
                    for future in as_completed(futures):
                        res = future.result()
                        if res:
                            if res == "ERROR_BCRYPT_MISSING":
                                self.parent.after(0, lambda: messagebox.showerror("Error", "Bcrypt library missing!"))
                                self.is_running = False
                                self.reset_ui()
                                return
                            found = res
                            for f in futures: f.cancel()
                            break
                    tried += len(chunk)
                    elapsed = time.time() - start_time
                    speed = tried / elapsed if elapsed > 0 else 0
                    progress = (tried / total_combos) * 100 if total_combos > 0 else 0
                    self.parent.after(0, self.update_ui, progress, speed, tried, elapsed, found)
                    if found: break

        if self.is_running:
            self.parent.after(0, self.finish_crack, "Permutation exhausted. Hash not found.")
        else:
            self.parent.after(0, self.finish_crack, "Stopped by user.")

    # ✅ BARU: Personalized Cracking Method
    def crack_personalized(self, target_hash, hash_type):
        workers = int(self.spin_workers.get())
        
        # Get user input
        name = self.entry_name.get().strip()
        birthdate = self.entry_birthdate.get().strip()
        fav_numbers = self.entry_fav_numbers.get().strip()
        email = self.entry_email.get().strip()
        phone = self.entry_phone.get().strip()
        
        if not any([name, birthdate, fav_numbers, email, phone]):
            self.parent.after(0, lambda: messagebox.showerror("Error", "Please fill at least one field!"))
            self.reset_ui()
            return
        
        self.lbl_status.config(text="Status: Generating personalized combinations...")
        
        # Generate all combinations
        combinations = list(generate_personalized_combinations(
            name, birthdate, fav_numbers, email, phone,
            use_capitalization=self.var_capitalization.get(),
            use_separators=self.var_separators.get(),
            use_years=self.var_years.get(),
            use_common_numbers=self.var_common_numbers.get()
        ))
        
        total_combos = len(combinations)
        self.lbl_status.config(text=f"Status: Generated {total_combos:,} combinations. Cracking...")
        
        start_time = time.time()
        tried = 0
        found = None
        
        batch_size = 100 if hash_type == "bcrypt" else 5000
        
        with ProcessPoolExecutor(max_workers=workers) as executor:
            for i in range(0, total_combos, batch_size):
                if not self.is_running: break
                
                batch = combinations[i:i+batch_size]
                sub_batches = [batch[j::workers] for j in range(workers)]
                args_list = [(sb, hash_type, target_hash) for sb in sub_batches]
                
                futures = [executor.submit(wordlist_worker, arg) for arg in args_list]
                for future in as_completed(futures):
                    res = future.result()
                    if res:
                        if res == "ERROR_BCRYPT_MISSING":
                            self.parent.after(0, lambda: messagebox.showerror("Error", "Bcrypt library missing!"))
                            self.is_running = False
                            self.reset_ui()
                            return
                        found = res
                        for f in futures: f.cancel()
                        break
                
                tried += len(batch)
                
                elapsed = time.time() - start_time
                speed = tried / elapsed if elapsed > 0 else 0
                progress = (tried / total_combos) * 100 if total_combos > 0 else 0
                
                self.parent.after(0, self.update_ui, progress, speed, tried, elapsed, found)
                if found: break

        if self.is_running:
            self.parent.after(0, self.finish_crack, "Personalized combinations exhausted. Hash not found.")
        else:
            self.parent.after(0, self.finish_crack, "Stopped by user.")

    def update_ui(self, progress, speed, tried, elapsed, found):
        self.progress_var.set(progress)
        self.lbl_stats.config(text=f"Speed: {speed:,.2f} H/s | Tried: {tried:,} | Time: {elapsed:.1f}s")
        if found:
            self.txt_result.config(state=tk.NORMAL)
            self.txt_result.delete("1.0", tk.END)
            self.txt_result.insert(tk.END, f"SUCCESS!\n\nHash: {self.entry_target_hash.get()}\nPassword: {found}")
            self.txt_result.config(state=tk.DISABLED)
            self.is_running = False
            self.reset_ui()

    def finish_crack(self, message):
        self.lbl_status.config(text=f"Status: {message}")
        self.reset_ui()