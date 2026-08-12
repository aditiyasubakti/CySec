"""
Payload Loader - Load payloads from text files
"""

import os


class PayloadLoader:
    """Load payloads from files in pylds/ folder"""
    
    def __init__(self, base_folder=None):
        # Path ke folder pylds
        if base_folder is None:
            # Default: lib/payloads/pylds/
            base_folder = os.path.join(os.path.dirname(__file__), "pylds")
        self.base_folder = base_folder
        self._cache = {}
    
    def _load_file(self, filepath):
        """Load payloads dari file, ignore comments dan empty lines"""
        if filepath in self._cache:
            return self._cache[filepath]
        
        payloads = []
        full_path = os.path.join(self.base_folder, filepath)
        
        if not os.path.exists(full_path):
            print(f"[!] Payload file not found: {full_path}")
            return []
        
        try:
            with open(full_path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    # Skip empty lines dan comments
                    if line and not line.startswith('#'):
                        payloads.append(line)
        except Exception as e:
            print(f"[!] Error loading {filepath}: {e}")
            return []
        
        self._cache[filepath] = payloads
        return payloads
    
    def _load_payloads_with_delay(self, filepath):
        """Load time-based payloads dengan format PAYLOAD|DELAY"""
        raw_payloads = self._load_file(filepath)
        result = []
        
        for line in raw_payloads:
            if '|' in line:
                parts = line.rsplit('|', 1)
                if len(parts) == 2:
                    payload = parts[0]
                    try:
                        delay = float(parts[1])
                        result.append((payload, delay))
                    except ValueError:
                        result.append((payload, 5))
            else:
                result.append((line, 5))
        
        return result
    
    def _load_fingerprint_payloads(self, filepath):
        """Load fingerprint payloads dengan format DBMS|PAYLOAD"""
        raw_payloads = self._load_file(filepath)
        result = {}
        
        for line in raw_payloads:
            if '|' in line:
                parts = line.split('|', 1)
                if len(parts) == 2:
                    dbms = parts[0].strip()
                    payload = parts[1].strip()
                    if dbms not in result:
                        result[dbms] = []
                    result[dbms].append(payload)
        
        return result


# ============================================================================
# GLOBAL LOADER INSTANCE
# ============================================================================
_loader = PayloadLoader()


# ============================================================================
# SQL INJECTION PAYLOADS
# ============================================================================
def get_boolean_payloads(risk_level=1):
    """Get boolean payloads based on risk level"""
    payloads = _loader._load_file("sqli/boolean.txt")
    count = min(risk_level * 10, len(payloads))
    return payloads[:count]


def get_error_payloads(risk_level=1):
    """Get error payloads based on risk level"""
    payloads = _loader._load_file("sqli/error.txt")
    count = min(risk_level * 5, len(payloads))
    return payloads[:count]


def get_time_payloads(risk_level=1):
    """Get time payloads based on risk level"""
    payloads = _loader._load_payloads_with_delay("sqli/time.txt")
    count = min(risk_level * 3, len(payloads))
    return payloads[:count]


def get_union_payloads(risk_level=1):
    """Get union payloads based on risk level"""
    payloads = _loader._load_file("sqli/union.txt")
    count = min(risk_level * 4, len(payloads))
    return payloads[:count]


def get_fingerprint_payloads():
    """Get database fingerprinting payloads"""
    return _loader._load_fingerprint_payloads("sqli/fingerprint.txt")


# ============================================================================
# SIGNATURES
# ============================================================================
def get_error_signatures():
    """Get all error signatures"""
    return _loader._load_file("signatures/error.txt")


def get_success_signatures():
    """Get all success signatures"""
    return _loader._load_file("signatures/success.txt")


# ============================================================================
# XSS PAYLOADS
# ============================================================================
def get_xss_reflected_payloads():
    """Get reflected XSS payloads"""
    return _loader._load_file("xss/reflected.txt")


def get_xss_stored_payloads():
    """Get stored XSS payloads"""
    return _loader._load_file("xss/stored.txt")


# ============================================================================
# LFI PAYLOADS
# ============================================================================
def get_lfi_basic_payloads():
    """Get basic LFI payloads"""
    return _loader._load_file("lfi/basic.txt")


# ============================================================================
# DEBUG / INFO
# ============================================================================
def list_available_payloads():
    """List semua file payload yang tersedia"""
    result = {}
    if not os.path.exists(_loader.base_folder):
        return result
    
    for root, dirs, files in os.walk(_loader.base_folder):
        category = os.path.relpath(root, _loader.base_folder)
        if category == '.':
            category = 'root'
        
        txt_files = [f for f in files if f.endswith('.txt')]
        if txt_files:
            result[category] = txt_files
    
    return result


if __name__ == "__main__":
    print("=" * 60)
    print("PAYLOAD LOADER TEST")
    print("=" * 60)
    
    print("\n[+] Available payload files:")
    for category, files in list_available_payloads().items():
        print(f"  {category}/")
        for f in files:
            print(f"    - {f}")
    
    print(f"\n[+] Boolean payloads: {len(get_boolean_payloads(3))}")
    print(f"[+] Error payloads: {len(get_error_payloads(3))}")
    print(f"[+] Time payloads: {len(get_time_payloads(3))}")
    print(f"[+] Union payloads: {len(get_union_payloads(3))}")
    print(f"[+] Error signatures: {len(get_error_signatures())}")
    print(f"[+] Success signatures: {len(get_success_signatures())}")