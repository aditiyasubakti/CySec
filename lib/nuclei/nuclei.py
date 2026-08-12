"""
Nuclei - Advanced CVE-based Vulnerability Scanner (MODULAR WAF EDITION)
========================================================================
Support ALL Nuclei template features:
- HTTP, HTTPS, TCP, SSL, Network, DNS protocols
- Clusterbomb, Pitchfork, Batteringram attacks
- Dynamic variables (FQDN, RDN, DN, SD, date_time, etc)
- HELPER VARIABLES from template YAML (variables: section)
- Binary matchers (file signatures)
- DSL matchers (complex expressions)
- Extractors (data extraction)
- Part specification (body, header, all)
- Negative matchers (!contains, !regex)
- Raw HTTP requests
- Follow redirects
- Max-size response limiting
- All official Nuclei templates compatible
- ULTRA-STRICT ANTI FALSE POSITIVE FILTER (via waf.py)
- WAF DETECTION & LOGGING (via waf.py)
- REAL-TIME PROGRESS BAR & ETA
- FULL CVE TEMPLATES via cves.json (FAST INDEXING!)
- SMART PATH RESOLUTION (Windows/Linux compatible)
- JSONL (JSON Lines) FORMAT SUPPORT
- LOCAL TEMPLATES AUTO-DETECT FIX
- MULTI-TARGET SCANNING (Single URL or File .txt)

Architecture:
- nuclei.py  → Scanner utama
- waf.py     → WAF Detector & False Positive Filter (modular)
"""

import hashlib
import itertools
import json
import os
import random
import re
import socket
import ssl
import struct
import sys
import threading
import time
import tkinter as tk
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

# ============================================================================
# YAML IMPORT
# ============================================================================
try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False
    print("[!] PyYAML not installed. Run: pip install pyyaml")


# ============================================================================
# ✅ WAF MODULE IMPORT (Modular)
# ============================================================================
try:
    from lib.nuclei.waf import (detect_waf_type, is_likely_false_positive,
                                list_all_wafs)
    WAF_MODULE_AVAILABLE = True
    print("[✓] WAF Detector module (waf.py) loaded successfully")
except ImportError as e:
    WAF_MODULE_AVAILABLE = False
    print(f"[!] WAF Detector module not found: {e}")
    print("[!] Falling back to basic false positive detection")
    
    # Fallback function jika waf.py tidak ada
    def is_likely_false_positive(response_text, response_headers, matchers, status_code=0):
        """Basic fallback false positive detection"""
        try:
            content_length = response_headers.get('Content-Length', '0')
            if str(content_length) == '0' or len(response_text.strip()) == 0:
                return True
            if len(response_text.strip()) < 100:
                return True
            text_lower = response_text.lower()
            basic_patterns = [
                "<title>loading</title>",
                "<title>404 not found</title>",
                "<title>500 internal server error</title>",
                "access denied",
                "request blocked",
            ]
            return any(p in text_lower for p in basic_patterns)
        except Exception:
            return False
    
    def detect_waf_type(response_text, response_headers):
        """Fallback WAF detection"""
        return None


# ============================================================================
# ✅ JSON/JSONL LOADER (Auto-detect format)
# ============================================================================
def load_json_file(filepath):
    """Load JSON file - support both JSON array and JSONL (JSON Lines) format"""
    items = []
    parse_errors = 0
    
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read().strip()
        
        if not content:
            return [], ["Empty file"]
        
        try:
            data = json.loads(content)
            if isinstance(data, list):
                print(f"[✓] Loaded as JSON array: {len(data)} items")
                return data, []
            elif isinstance(data, dict):
                print(f"[✓] Loaded as single JSON object")
                return [data], []
        except json.JSONDecodeError:
            pass
        
        print("[✓] Detected JSONL format (JSON Lines), parsing line by line...")
        lines = content.splitlines()
        
        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            if not line:
                continue
            if line.startswith('#') or line.startswith('//'):
                continue
            
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    items.append(item)
                elif isinstance(item, list):
                    items.extend(item)
            except json.JSONDecodeError as e:
                parse_errors += 1
                if parse_errors <= 5:
                    print(f"[!] JSONL parse error at line {line_num}: {str(e)[:80]}")
        
        print(f"[✓] Loaded {len(items)} items from JSONL ({parse_errors} parse errors)")
        return items, [f"JSONL parse errors: {parse_errors}"] if parse_errors > 0 else []
    
    except Exception as e:
        return [], [f"File read error: {str(e)[:200]}"]


# ============================================================================
# ✅ HELPER: Auto-detect path (FIXED - lebih robust)
# ============================================================================
def get_script_dir():
    """Get absolute directory of this script (nuclei.py)"""
    if '__file__' in globals():
        return os.path.dirname(os.path.abspath(__file__))
    
    if sys.argv and sys.argv[0]:
        return os.path.dirname(os.path.abspath(sys.argv[0]))
    
    return os.getcwd()


def get_cve_folder_path():
    """Auto-detect folder cve/ dengan multiple fallback paths"""
    script_dir = get_script_dir()
    
    options = [
        os.path.join(script_dir, "cve"),
        os.path.join(os.path.dirname(script_dir), "cve"),
        os.path.join(os.path.dirname(os.path.dirname(script_dir)), "cve"),
        os.path.join(os.getcwd(), "cve"),
        os.path.join(os.getcwd(), "lib", "nuclei", "cve"),
    ]
    
    for opt in options:
        opt = os.path.abspath(opt)
        if os.path.exists(opt) and os.path.isdir(opt):
            return opt
    
    fallback = os.path.join(script_dir, "cve")
    return fallback


def find_nuclei_templates_path():
    """Auto-detect nuclei-templates folder dari GitHub clone"""
    script_dir = get_script_dir()
    
    options = [
        os.path.join(script_dir, "nuclei-templates"),
        os.path.join(os.path.dirname(script_dir), "nuclei-templates"),
        os.path.join(os.path.dirname(os.path.dirname(script_dir)), "nuclei-templates"),
        os.path.join(os.getcwd(), "nuclei-templates"),
        os.path.join(os.getcwd(), "lib", "nuclei", "nuclei-templates"),
        os.path.expanduser("~/nuclei-templates"),
        os.path.expanduser("~/tools/nuclei-templates"),
        "/opt/nuclei-templates",
        "/usr/local/share/nuclei-templates",
    ]
    
    for opt in options:
        opt = os.path.abspath(opt)
        if os.path.exists(opt) and os.path.isdir(opt):
            return opt
    
    return ""


def normalize_path(path):
    """Normalisasi path untuk cross-platform compatibility"""
    if not path:
        return ""
    path = path.replace('\\', os.sep).replace('/', os.sep)
    path = os.path.normpath(path)
    return path


# ============================================================================
# DYNAMIC VARIABLE GENERATOR
# ============================================================================
class DynamicVariableGenerator:
    @staticmethod
    def generate(base_url):
        try:
            parsed = urllib.parse.urlparse(base_url)
            hostname = parsed.netloc.split(':')[0]
            parts = hostname.split('.')
            now = datetime.now()
            
            variables = {
                '{{BaseURL}}': base_url.rstrip('/'),
                '{{Hostname}}': hostname,
                '{{Host}}': hostname,
                '{{Scheme}}': parsed.scheme or 'http',
                '{{Path}}': parsed.path or '/',
                '{{Port}}': str(parsed.port or (443 if parsed.scheme == 'https' else 80)),
                '{{FQDN}}': hostname,
                '{{RDN}}': '.'.join(parts[-2:]) if len(parts) >= 2 else hostname,
                '{{DN}}': parts[-2] if len(parts) >= 2 else parts[0],
                '{{SD}}': parts[0] if len(parts) > 2 else '',
                '{{TLD}}': parts[-1] if parts else '',
                '{{date_time("%Y")}}': now.strftime('%Y'),
                '{{date_time("%y")}}': now.strftime('%y'),
                '{{date_time("%m")}}': now.strftime('%m'),
                '{{date_time("%d")}}': now.strftime('%d'),
                '{{date_time("%H")}}': now.strftime('%H'),
                '{{date_time("%M")}}': now.strftime('%M'),
                '{{date_time("%S")}}': now.strftime('%S'),
                '{{date_time("%Y%m%d")}}': now.strftime('%Y%m%d'),
                '{{date_time("%Y%m")}}': now.strftime('%Y%m'),
                '{{randstr}}': ''.join(random.choices('abcdefghijklmnopqrstuvwxyz', k=8)),
                '{{randstr_4}}': ''.join(random.choices('abcdefghijklmnopqrstuvwxyz', k=4)),
                '{{randstr_8}}': ''.join(random.choices('abcdefghijklmnopqrstuvwxyz', k=8)),
                '{{randstr_16}}': ''.join(random.choices('abcdefghijklmnopqrstuvwxyz', k=16)),
                '{{random_int}}': str(random.randint(1000, 9999)),
            }
            return variables
        except Exception as e:
            print(f"[!] Error generating variables: {e}")
            return {'{{BaseURL}}': base_url}
    
    @staticmethod
    def replace_all(text, variables):
        if not isinstance(text, str):
            return text
        result = text
        for key, value in variables.items():
            result = result.replace(key, str(value))
        return result


# ============================================================================
# PAYLOAD GENERATOR
# ============================================================================
class PayloadGenerator:
    @staticmethod
    def process_payloads(payloads_dict, variables):
        processed = {}
        for key, values in payloads_dict.items():
            if not isinstance(values, list):
                values = [values]
            processed_values = []
            for value in values:
                processed_value = DynamicVariableGenerator.replace_all(str(value), variables)
                processed_values.append(processed_value)
            processed[key] = processed_values
        return processed
    
    @staticmethod
    def generate_clusterbomb(payloads_dict):
        keys = list(payloads_dict.keys())
        value_lists = [payloads_dict[k] for k in keys]
        combinations = []
        for combo in itertools.product(*value_lists):
            combinations.append(dict(zip(keys, combo)))
        return combinations
    
    @staticmethod
    def generate_pitchfork(payloads_dict):
        keys = list(payloads_dict.keys())
        value_lists = [payloads_dict[k] for k in keys]
        max_len = max(len(v) for v in value_lists)
        combinations = []
        for i in range(max_len):
            combo = {}
            for j, key in enumerate(keys):
                idx = i % len(value_lists[j])
                combo[key] = value_lists[j][idx]
            combinations.append(combo)
        return combinations
    
    @staticmethod
    def generate_batteringram(payloads_dict):
        keys = list(payloads_dict.keys())
        if not keys:
            return [{}]
        all_values = []
        for key in keys:
            for value in payloads_dict[key]:
                all_values.append({key: value})
        return all_values
    
    @staticmethod
    def replace_in_path(path, combo):
        result = path
        for key, value in combo.items():
            result = result.replace(f'{{{{{key}}}}}', str(value))
        return result


# ============================================================================
# DSL EVALUATOR
# ============================================================================
class DSLEvaluator:
    @staticmethod
    def evaluate(expression, context):
        try:
            expr = expression.strip()
            
            if expr.startswith('!'):
                inner = expr[1:].strip()
                return not DSLEvaluator.evaluate(inner, context)
            
            match = re.match(r'contains\s*\(\s*(\w+)\s*,\s*["\'](.+?)["\']\s*\)', expr, re.IGNORECASE)
            if match:
                part_name, search_str = match.groups()
                part_content = context.get(part_name, '')
                return search_str.lower() in str(part_content).lower()
            
            match = re.match(r'contains\s*\(\s*tolower\s*\(\s*(\w+)\s*\)\s*,\s*["\'](.+?)["\']\s*\)', expr, re.IGNORECASE)
            if match:
                part_name, search_str = match.groups()
                part_content = context.get(part_name, '').lower()
                return search_str.lower() in part_content
            
            match = re.match(r'regex\s*\(\s*(\w+)\s*,\s*["\'](.+?)["\']\s*\)', expr, re.IGNORECASE)
            if match:
                part_name, pattern = match.groups()
                part_content = context.get(part_name, '')
                return bool(re.search(pattern, str(part_content), re.IGNORECASE))
            
            match = re.match(r'status_code\s*([<>=!]+)\s*(\d+)', expr)
            if match:
                op, value = match.groups()
                status = context.get('status_code', 0)
                value = int(value)
                if op == '==': return status == value
                if op == '!=': return status != value
                if op == '>': return status > value
                if op == '<': return status < value
                if op == '>=': return status >= value
                if op == '<=': return status <= value
            
            match = re.match(r'content_length\s*([<>=!]+)\s*(\d+)', expr)
            if match:
                op, value = match.groups()
                length = context.get('content_length', 0)
                value = int(value)
                if op == '==': return length == value
                if op == '!=': return length != value
                if op == '>': return length > value
                if op == '<': return length < value
                if op == '>=': return length >= value
                if op == '<=': return length <= value
            
            if expr.lower() == 'true': return True
            if expr.lower() == 'false': return False
            
            return False
        except Exception as e:
            print(f"[!] DSL evaluation error: {e}")
            return False
    
    @staticmethod
    def evaluate_all(expressions, context, condition='and'):
        if not expressions: return True
        results = [DSLEvaluator.evaluate(expr, context) for expr in expressions]
        if condition == 'and': return all(results)
        else: return any(results)


# ============================================================================
# EXTRACTOR
# ============================================================================
class Extractor:
    @staticmethod
    def extract(extractors, response_text, response_headers, status_code):
        extracted = {}
        if not extractors or not isinstance(extractors, list):
            return extracted
        
        context = {
            'body': response_text,
            'header': '\n'.join([f"{k}: {v}" for k, v in response_headers.items()]),
            'all': response_text + '\n' + '\n'.join([f"{k}: {v}" for k, v in response_headers.items()]),
            'status_code': status_code,
        }
        
        for extractor in extractors:
            if not isinstance(extractor, dict): continue
            
            ext_type = extractor.get('type', 'regex')
            part = extractor.get('part', 'body')
            name = extractor.get('name', ext_type)
            group = extractor.get('group', 0)
            content = context.get(part, '')
            
            if ext_type == 'regex':
                patterns = extractor.get('regex', [])
                if not isinstance(patterns, list): patterns = [patterns]
                for pattern in patterns:
                    try:
                        matches = re.findall(pattern, content, re.IGNORECASE)
                        if matches:
                            if isinstance(matches[0], tuple):
                                extracted[name] = [m[group] if group < len(m) else m[0] for m in matches]
                            else:
                                extracted[name] = matches
                            break
                    except: pass
            elif ext_type == 'kval':
                keys = extractor.get('kval', [])
                if not isinstance(keys, list): keys = [keys]
                for key in keys:
                    if key in response_headers:
                        extracted[name] = [response_headers[key]]
                        break
            elif ext_type == 'json':
                try:
                    data = json.loads(content)
                    json_paths = extractor.get('json', [])
                    if not isinstance(json_paths, list): json_paths = [json_paths]
                    for path in json_paths:
                        value = Extractor._get_json_value(data, path)
                        if value is not None:
                            extracted[name] = [str(value)]
                            break
                except: pass
        
        return extracted
    
    @staticmethod
    def _get_json_value(data, path):
        try:
            parts = path.split('.')
            current = data
            for part in parts:
                if isinstance(current, dict): current = current.get(part)
                elif isinstance(current, list) and part.isdigit(): current = current[int(part)]
                else: return None
                if current is None: return None
            return current
        except: return None


# ============================================================================
# ADVANCED MATCHERS (FIXED: No matchers = No match)
# ============================================================================
class AdvancedMatchers:
    @staticmethod
    def get_content(part, response_text, response_headers, raw_response=b''):
        if part == 'body': return response_text
        elif part == 'header': return '\n'.join([f"{k}: {v}" for k, v in response_headers.items()])
        elif part == 'all':
            header_str = '\n'.join([f"{k}: {v}" for k, v in response_headers.items()])
            return header_str + '\n\n' + response_text
        elif part == 'raw':
            try: return raw_response.decode('utf-8', errors='ignore')
            except: return response_text
        return response_text
    
    @staticmethod
    def check_matcher(matcher, response_text, response_headers, status_code, raw_response=b''):
        if not isinstance(matcher, dict): return False, ""
        
        matcher_type = matcher.get('type', 'word')
        part = matcher.get('part', 'body')
        condition = matcher.get('condition', 'and')
        negative = matcher.get('negative', False)
        
        content = AdvancedMatchers.get_content(part, response_text, response_headers, raw_response)
        matched = False
        matched_value = ""
        
        if matcher_type == 'word':
            words = matcher.get('words', [])
            if not isinstance(words, list): words = [words]
            content_lower = content.lower()
            matches = [w for w in words if str(w).lower() in content_lower]
            if condition == 'and': matched = len(matches) == len(words)
            else: matched = len(matches) > 0
            if matched: matched_value = f"Words: {', '.join(str(w) for w in matches[:3])}"
        
        elif matcher_type == 'regex':
            regexes = matcher.get('regex', [])
            if not isinstance(regexes, list): regexes = [regexes]
            matches = []
            for regex in regexes:
                try:
                    if re.search(str(regex), content, re.IGNORECASE):
                        matches.append(str(regex))
                except: pass
            if condition == 'and': matched = len(matches) == len(regexes)
            else: matched = len(matches) > 0
            if matched: matched_value = f"Regex: {', '.join(matches[:2])}"
        
        elif matcher_type == 'binary':
            binary_patterns = matcher.get('binary', [])
            if not isinstance(binary_patterns, list): binary_patterns = [binary_patterns]
            try:
                if raw_response: response_hex = raw_response.hex().lower()
                else: response_hex = content.encode('utf-8', errors='ignore').hex().lower()
            except: response_hex = ""
            matches = []
            for pattern in binary_patterns:
                pattern_lower = str(pattern).lower()
                if pattern_lower in response_hex: matches.append(pattern_lower)
            if condition == 'and': matched = len(matches) == len(binary_patterns)
            else: matched = len(matches) > 0
            if matched: matched_value = f"Binary: {', '.join(matches[:3])}"
        
        elif matcher_type == 'status':
            statuses = matcher.get('status', [])
            if not isinstance(statuses, list): statuses = [statuses]
            try:
                statuses_int = [int(s) for s in statuses]
                matched = status_code in statuses_int
            except: matched = False
            if matched: matched_value = f"Status: {status_code}"
        
        elif matcher_type == 'size':
            sizes = matcher.get('size', [])
            if not isinstance(sizes, list): sizes = [sizes]
            try:
                sizes_int = [int(s) for s in sizes]
                matched = len(content) in sizes_int
            except: matched = False
            if matched: matched_value = f"Size: {len(content)}"
        
        elif matcher_type == 'dsl':
            dsl_expressions = matcher.get('dsl', [])
            if not isinstance(dsl_expressions, list): dsl_expressions = [dsl_expressions]
            context = {
                'body': response_text,
                'header': '\n'.join([f"{k}: {v}" for k, v in response_headers.items()]),
                'all': content,
                'status_code': status_code,
                'content_length': len(content),
            }
            matched = DSLEvaluator.evaluate_all(dsl_expressions, context, condition)
            if matched: matched_value = f"DSL matched ({len(dsl_expressions)} expressions)"
        
        if negative:
            matched = not matched
            if matched: matched_value = f"Negative: {matched_value}"
        
        return matched, matched_value
    
    @staticmethod
    def check_all(matchers, response_text, response_headers, status_code, condition='and', raw_response=b''):
        # ✅ BARU: Jika tidak ada matchers, return False (bukan True!)
        if not matchers or not isinstance(matchers, list):
            return False, ["No matchers defined - skipped"]
        
        results = []
        for matcher in matchers:
            matched, value = AdvancedMatchers.check_matcher(
                matcher, response_text, response_headers, status_code, raw_response
            )
            results.append({'matched': matched, 'value': value, 'type': matcher.get('type', 'unknown')})
        
        if not results:
            return False, []
        
        if condition == 'and':
            final = all(r['matched'] for r in results)
        else:
            final = any(r['matched'] for r in results)
        
        details = [r['value'] for r in results if r['matched']]
        return final, details


# ============================================================================
# ✅ NUCLEI TEMPLATE (LAZY LOADING + HELPER VARIABLES SUPPORT)
# ============================================================================
class NucleiTemplate:
    """Representasi template Nuclei - Support lazy loading & helper variables"""
    
    def __init__(self, filepath=None, metadata=None):
        self.filepath = filepath
        self.id = ""
        self.name = ""
        self.author = ""
        self.severity = "info"
        self.description = ""
        self.tags = []
        self.reference = []
        self.cvss_score = "0.0"
        self.cve_id = ""
        self.classification = {}
        self.metadata = {}
        
        self.http_requests = []
        self.tcp_requests = []
        self.ssl_requests = []
        self.network_requests = []
        self.dns_requests = []
        self.raw_requests = []
        
        self.variables = {}
        
        self.parse_errors = []
        self._yaml_loaded = False
        
        if metadata:
            self._load_from_metadata(metadata)
        elif filepath:
            self._parse_file()
    
    def _load_from_metadata(self, metadata):
        """Load template info dari metadata cves.json"""
        try:
            self.id = metadata.get('ID', '')
            info = metadata.get('Info', {})
            
            self.name = info.get('Name', self.id)
            self.severity = str(info.get('Severity', 'info')).lower()
            self.description = info.get('Description', '')
            
            valid_severities = ['critical', 'high', 'medium', 'low', 'info', 'unknown']
            if self.severity not in valid_severities:
                self.severity = 'info'
            
            classification = info.get('Classification', {})
            if isinstance(classification, dict):
                self.cvss_score = str(classification.get('CVSSScore', '0.0'))
                self.cve_id = classification.get('CVE-ID', self.id)
            
            file_path = metadata.get('file_path', '')
            if file_path:
                parts = file_path.replace('\\', '/').split('/')
                if len(parts) >= 2:
                    self.tags = [parts[0]]
            
            self.filepath = metadata.get('file_path', '')
            
        except Exception as e:
            self.parse_errors.append(f"Metadata error: {str(e)[:100]}")
    
    def _parse_file(self):
        """Parse YAML file - dengan fallback ID & helper variables support"""
        if self._yaml_loaded:
            return
        
        if not YAML_AVAILABLE:
            self.parse_errors.append("PyYAML not available")
            return
        
        if not self.filepath:
            self.parse_errors.append("No filepath specified")
            return
        
        self.filepath = normalize_path(self.filepath)
        
        if not os.path.exists(self.filepath):
            self.parse_errors.append(f"File not found: {self.filepath}")
            return
        
        try:
            with open(self.filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            if not content.strip():
                self.parse_errors.append("Empty file")
                return
            
            data = yaml.safe_load(content)
            if not data or not isinstance(data, dict):
                self.parse_errors.append(f"Invalid YAML (type: {type(data).__name__})")
                return
            
            yaml_id = data.get('id', '')
            if not yaml_id:
                yaml_id = data.get('ID', '') or data.get('template-id', '')
            
            if not yaml_id:
                yaml_id = os.path.splitext(os.path.basename(self.filepath))[0]
            
            self.id = str(yaml_id).strip()
            
            info = data.get('info', {})
            if not isinstance(info, dict):
                info = {}
            
            self.name = str(info.get('name', self.id)).strip()
            self.author = str(info.get('author', 'unknown')).strip()
            self.description = str(info.get('description', '')).strip()
            
            raw_severity = str(info.get('severity', 'info')).strip().lower()
            valid_severities = ['critical', 'high', 'medium', 'low', 'info', 'unknown']
            self.severity = raw_severity if raw_severity in valid_severities else 'info'
            
            tags = info.get('tags', [])
            if isinstance(tags, str):
                self.tags = [t.strip() for t in tags.split(',') if t.strip()]
            elif isinstance(tags, list):
                self.tags = [str(t).strip() for t in tags]
            
            ref = info.get('reference', [])
            if isinstance(ref, str): self.reference = [ref]
            elif isinstance(ref, list): self.reference = [str(r) for r in ref]
            
            classification = info.get('classification', {})
            if isinstance(classification, dict):
                self.cvss_score = str(classification.get('cvss-score', '0.0'))
                self.cve_id = str(classification.get('cve-id', self.id))
            
            variables_section = data.get('variables', {})
            if isinstance(variables_section, dict):
                for key, value in variables_section.items():
                    var_key = f'{{{{{key}}}}}'
                    self.variables[var_key] = str(value)
            
            for req_type in ['http', 'tcp', 'ssl', 'network', 'dns', 'raw', 'headless', 'file', 'code']:
                reqs = data.get(req_type, [])
                if isinstance(reqs, dict): reqs = [reqs]
                elif not isinstance(reqs, list): reqs = []
                
                if req_type == 'http': self.http_requests = reqs
                elif req_type == 'tcp': self.tcp_requests = reqs
                elif req_type == 'ssl': self.ssl_requests = reqs
                elif req_type == 'network': self.network_requests = reqs
                elif req_type == 'dns': self.dns_requests = reqs
                elif req_type == 'raw': self.raw_requests = reqs
            
            self._yaml_loaded = True
            
        except yaml.YAMLError as e:
            self.parse_errors.append(f"YAML error: {str(e)[:200]}")
        except Exception as e:
            self.parse_errors.append(f"Parse error: {str(e)[:200]}")
    
    def ensure_yaml_loaded(self):
        """Pastikan YAML sudah di-load sebelum eksekusi"""
        if self._yaml_loaded:
            return
        
        if not self.filepath:
            self.parse_errors.append("No filepath specified")
            return
        
        self.filepath = normalize_path(self.filepath)
        
        if not os.path.isabs(self.filepath):
            nuclei_path = find_nuclei_templates_path()
            if nuclei_path:
                full_path = os.path.join(nuclei_path, self.filepath)
                full_path = normalize_path(full_path)
                if os.path.exists(full_path):
                    self.filepath = full_path
                else:
                    self.parse_errors.append(f"File not found: {full_path}")
                    return
            else:
                self.parse_errors.append(f"Cannot resolve relative path: {self.filepath}")
                return
        
        if not os.path.exists(self.filepath):
            self.parse_errors.append(f"File not found: {self.filepath}")
            return
        
        self._parse_file()
    
    def is_valid(self):
        return bool(self.id)
    
    def __repr__(self):
        return f"<NucleiTemplate {self.id} ({self.severity})>"


# ============================================================================
# ✅ CVE DATABASE
# ============================================================================
class CVEDatabase:
    """Database CVE - Support Local, Full CVE (cves.json JSONL), dan Recursive Scan"""
    
    def __init__(self, cve_folder=None, use_full_cve=False, full_cve_path=None, use_cves_json=True):
        if cve_folder is None:
            cve_folder = get_cve_folder_path()
        
        self.cve_folder = os.path.abspath(cve_folder) if cve_folder else ""
        self.use_full_cve = use_full_cve
        self.full_cve_path = os.path.abspath(full_cve_path) if full_cve_path else find_nuclei_templates_path()
        self.use_cves_json = use_cves_json
        self.severity_folders = ['critical', 'high', 'medium', 'low', 'info']
        self._index = {}
        self._errors = []
        self._stats = {sev: 0 for sev in self.severity_folders}
        self._build_index()
    
    def _build_index(self):
        if not YAML_AVAILABLE:
            self._errors.append("PyYAML not available")
            return
        
        if self.use_full_cve:
            if not self.full_cve_path or not os.path.exists(self.full_cve_path):
                self._errors.append(f"Full CVE folder not found: {self.full_cve_path}")
                return
            
            cves_json_path = os.path.join(self.full_cve_path, "cves.json")
            if self.use_cves_json and os.path.exists(cves_json_path):
                self._load_from_cves_json(cves_json_path)
            else:
                self._scan_full_cve_templates_recursive()
        else:
            if not os.path.exists(self.cve_folder):
                self._errors.append(f"CVE folder not found: {self.cve_folder}")
                return
            
            self._scan_local_templates()
    
    def _load_from_cves_json(self, json_path):
        """Load templates dari cves.json (SUPER FAST!) dengan JSONL support"""
        try:
            data, load_errors = load_json_file(json_path)
            
            if load_errors:
                self._errors.extend(load_errors)
            
            if not data:
                self._errors.append("cves.json is empty or could not be parsed")
                return
            
            loaded = 0
            skipped = 0
            
            for item in data:
                if not isinstance(item, dict):
                    continue
                
                try:
                    template = NucleiTemplate(metadata=item)
                    
                    if not template.is_valid():
                        skipped += 1
                        continue
                    
                    file_path = item.get('file_path', '')
                    if file_path:
                        file_path_normalized = normalize_path(file_path)
                        full_path = os.path.join(self.full_cve_path, file_path_normalized)
                        full_path = normalize_path(full_path)
                        
                        if os.path.exists(full_path):
                            template.filepath = full_path
                        else:
                            skipped += 1
                            continue
                    else:
                        skipped += 1
                        continue
                    
                    self._index[template.id] = {
                        'severity': template.severity,
                        'filepath': template.filepath,
                        'name': template.name,
                        'cvss': template.cvss_score,
                        'tags': template.tags,
                        'template_obj': template,
                    }
                    
                    if template.severity in self._stats:
                        self._stats[template.severity] += 1
                    
                    loaded += 1
                    
                except Exception as e:
                    self._errors.append(f"{item.get('ID', 'unknown')}: {str(e)[:100]}")
                    skipped += 1
            
            print(f"[✓] Loaded {loaded} templates from cves.json (skipped {skipped})")
            
        except Exception as e:
            self._errors.append(f"cves.json load error: {str(e)[:200]}")
    
    def _scan_full_cve_templates_recursive(self):
        """Fallback: Scan template dari nuclei-templates secara rekursif"""
        if not self.full_cve_path:
            return
        
        for root, dirs, files in os.walk(self.full_cve_path):
            dirs[:] = [d for d in dirs if not d.startswith('.')]
            
            for filename in files:
                if not filename.endswith(('.yaml', '.yml')):
                    continue
                
                filepath = os.path.join(root, filename)
                try:
                    template = NucleiTemplate(filepath=filepath)
                    if not template.is_valid():
                        continue
                    
                    self._index[template.id] = {
                        'severity': template.severity,
                        'filepath': filepath,
                        'name': template.name,
                        'cvss': template.cvss_score,
                        'tags': template.tags,
                        'template_obj': template,
                    }
                    
                    if template.severity in self._stats:
                        self._stats[template.severity] += 1
                
                except Exception as e:
                    pass
    
    def _scan_local_templates(self):
        """Scan template dari folder lokal"""
        total_files = 0
        total_loaded = 0
        total_errors = 0
        
        for severity in self.severity_folders:
            severity_folder = os.path.join(self.cve_folder, severity)
            
            if not os.path.exists(severity_folder):
                continue
            
            if not os.path.isdir(severity_folder):
                continue
            
            try:
                files = [f for f in os.listdir(severity_folder) 
                        if f.endswith(('.yaml', '.yml'))]
            except Exception as e:
                continue
            
            for filename in files:
                total_files += 1
                filepath = os.path.join(severity_folder, filename)
                
                try:
                    template = NucleiTemplate(filepath=filepath)
                    
                    if not template.is_valid():
                        total_errors += 1
                        continue
                    
                    self._index[template.id] = {
                        'severity': template.severity,
                        'filepath': filepath,
                        'name': template.name,
                        'cvss': template.cvss_score,
                        'tags': template.tags,
                        'template_obj': template,
                    }
                    
                    if template.severity in self._stats:
                        self._stats[template.severity] += 1
                    
                    total_loaded += 1
                    
                except Exception as e:
                    total_errors += 1
        
        print(f"[✓] LOCAL TEMPLATES: Loaded {total_loaded}/{total_files} templates ({total_errors} errors)")
    
    def load_template(self, template_id):
        if template_id not in self._index:
            return None
        
        template = self._index[template_id].get('template_obj')
        if template:
            template.ensure_yaml_loaded()
        
        return template
    
    def get_templates_by_severity(self, severity):
        severity = severity.lower().strip()
        return [tid for tid, data in self._index.items() if data['severity'] == severity]
    
    def get_all_template_ids(self, severities=None):
        if severities is None:
            return list(self._index.keys())
        severities_lower = [s.lower().strip() for s in severities]
        return [tid for tid, data in self._index.items() if data['severity'] in severities_lower]
    
    def get_stats(self):
        source = "Full CVE (cves.json)" if self.use_full_cve and self.use_cves_json else \
                 "Full CVE (recursive)" if self.use_full_cve else "Local (cve/)"
        path = self.full_cve_path if self.use_full_cve else self.cve_folder
        return {
            'total': len(self._index),
            'by_severity': self._stats.copy(),
            'errors': len(self._errors),
            'folder': path,
            'source': source,
        }
    
    def get_errors(self):
        return self._errors.copy()
    
    def reload(self, use_full_cve=False, full_cve_path=None, use_cves_json=True, cve_folder=None):
        """Reload database dengan konfigurasi baru"""
        self.use_full_cve = use_full_cve
        self.use_cves_json = use_cves_json
        if full_cve_path:
            self.full_cve_path = os.path.abspath(full_cve_path)
        if cve_folder:
            self.cve_folder = os.path.abspath(cve_folder)
        self._index = {}
        self._errors = []
        self._stats = {sev: 0 for sev in self.severity_folders}
        self._build_index()
    
    def test_local_path(self):
        """Test local path resolution (untuk debug)"""
        results = []
        results.append("=" * 80)
        results.append("LOCAL PATH DEBUG INFO")
        results.append("=" * 80)
        results.append("")
        results.append(f"Script directory: {get_script_dir()}")
        results.append(f"CVE folder (configured): {self.cve_folder}")
        results.append(f"Exists: {os.path.exists(self.cve_folder)}")
        results.append("")
        results.append(f"Stats: {self.get_stats()}")
        results.append("=" * 80)
        return results
    
    def test_path_resolution(self, sample_size=5):
        """Test path resolution untuk Full CVE"""
        results = []
        if not self.full_cve_path:
            return ["nuclei-templates path not set"]
        
        results.append(f"Base path: {self.full_cve_path}")
        results.append(f"Path exists: {os.path.exists(self.full_cve_path)}")
        
        cves_json = os.path.join(self.full_cve_path, "cves.json")
        results.append(f"cves.json exists: {os.path.exists(cves_json)}")
        
        if not os.path.exists(cves_json):
            return results
        
        data, _ = load_json_file(cves_json)
        results.append(f"cves.json loaded: {len(data)} entries")
        
        return results


# ============================================================================
# ✅ HTTP EXECUTOR (ULTRA ANTI-FP + WAF DETECTION)
# ============================================================================
class HTTPExecutor:
    @staticmethod
    def execute(request, base_url, timeout, retry, variables, template_variables=None):
        """Execute HTTP request dengan support helper variables dari template"""
        results = []
        
        # ✅ BARU: Validasi bahwa request memiliki matchers
        matchers = request.get('matchers', [])
        if not matchers:
            # Skip request tanpa matchers (kemungkinan false positive)
            return results
        
        all_variables = variables.copy()
        if template_variables:
            all_variables.update(template_variables)
        
        method = str(request.get('method', 'GET')).upper()
        paths = request.get('path', [base_url])
        headers = request.get('headers', {})
        matchers_condition = request.get('matchers-condition', 'and')
        extractors = request.get('extractors', [])
        max_size = request.get('max-size', 0)
        stop_at_first_match = request.get('stop-at-first-match', False)
        follow_redirects = request.get('redirects', False)
        max_redirects = request.get('max-redirects', 3)
        
        payloads_dict = request.get('payloads', {})
        attack_type = request.get('attack', '')
        
        if payloads_dict and attack_type:
            processed_payloads = PayloadGenerator.process_payloads(payloads_dict, all_variables)
            if attack_type == 'clusterbomb':
                combinations = PayloadGenerator.generate_clusterbomb(processed_payloads)
            elif attack_type == 'pitchfork':
                combinations = PayloadGenerator.generate_pitchfork(processed_payloads)
            elif attack_type == 'batteringram':
                combinations = PayloadGenerator.generate_batteringram(processed_payloads)
            else:
                combinations = PayloadGenerator.generate_clusterbomb(processed_payloads)
        else:
            combinations = [{}]
        
        if isinstance(paths, str): paths = [paths]
        elif not isinstance(paths, list): paths = [base_url]
        
        if not isinstance(headers, dict): headers = {}
        
        for combo in combinations:
            for path in paths:
                path = DynamicVariableGenerator.replace_all(str(path), all_variables)
                path = PayloadGenerator.replace_in_path(path, combo)
                
                processed_headers = {}
                for key, value in headers.items():
                    processed_headers[str(key)] = DynamicVariableGenerator.replace_all(str(value), all_variables)
                
                if 'User-Agent' not in processed_headers:
                    processed_headers['User-Agent'] = 'Mozilla/5.0 (Nuclei Scanner)'
                
                result = HTTPExecutor._execute_single(
                    method, path, processed_headers, matchers, matchers_condition,
                    extractors, timeout, retry, max_size, follow_redirects, max_redirects, combo
                )
                
                if result:
                    results.append(result)
                    if stop_at_first_match: return results
        
        return results
    
    @staticmethod
    def _execute_single(method, full_url, headers, matchers, matchers_condition,
                       extractors, timeout, retry, max_size, follow_redirects, 
                       max_redirects, combo):
        attempts = 2 if retry else 1
        response_text = ""
        status_code = 0
        response_headers = {}
        raw_response = b''
        
        for attempt in range(attempts):
            try:
                ssl_context = ssl._create_unverified_context()
                req = urllib.request.Request(full_url, headers=headers, method=method)
                
                if follow_redirects:
                    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl_context))
                    response = opener.open(req, timeout=timeout)
                else:
                    response = urllib.request.urlopen(req, context=ssl_context, timeout=timeout)
                
                status_code = response.getcode()
                response_headers = dict(response.headers)
                
                if max_size > 0: raw_response = response.read(max_size)
                else: raw_response = response.read()
                
                response_text = raw_response.decode('utf-8', errors='ignore')
                break
            
            except urllib.error.HTTPError as e:
                status_code = e.code
                response_headers = dict(e.headers)
                try:
                    if max_size > 0: raw_response = e.read(max_size)
                    else: raw_response = e.read()
                    response_text = raw_response.decode('utf-8', errors='ignore')
                except: response_text = ""
                break
            
            except Exception as e:
                if attempt == attempts - 1: return None
        
        # ✅ BARU: Deteksi WAF jika ada (untuk logging)
        if WAF_MODULE_AVAILABLE and status_code == 200 and len(response_text) > 0:
            waf_info = detect_waf_type(response_text, response_headers)
            if waf_info:
                print(f"[WAF] {full_url} - Detected: {waf_info['primary']['name']} "
                      f"({waf_info['primary']['confidence']}% confidence)")
        
        # ✅ Gunakan is_likely_false_positive dari waf.py
        if is_likely_false_positive(response_text, response_headers, matchers, status_code):
            return None
        
        # ✅ Validasi tambahan - jika tidak ada matchers, jangan anggap match
        if not matchers:
            return None

        matched, matched_details = AdvancedMatchers.check_all(
            matchers, response_text, response_headers, status_code,
            matchers_condition, raw_response
        )
        
        if matched:
            extracted = Extractor.extract(extractors, response_text, response_headers, status_code)
            
            result = {
                'protocol': 'HTTP',
                'url': full_url,
                'status': status_code,
                'response': response_text[:2000],
                'matched_details': matched_details,
                'extracted': extracted,
                'response_headers': response_headers,
            }
            
            # ✅ BARU: Tambah info WAF ke result jika terdeteksi
            if WAF_MODULE_AVAILABLE:
                waf_info = detect_waf_type(response_text, response_headers)
                if waf_info:
                    result['waf_detected'] = waf_info['primary']['name']
            
            if combo:
                combo_str = ', '.join([f'{k}="{v}"' for k, v in combo.items()])
                result['combo'] = combo_str
                result['matched_details'].append(f"Payloads: {combo_str}")
            
            if extracted:
                for key, values in extracted.items():
                    if values:
                        result['matched_details'].append(f"{key}: {', '.join(str(v) for v in values[:3])}")
            
            return result
        
        return None


# ============================================================================
# TCP/SSL/NETWORK/DNS EXECUTORS
# ============================================================================
class TCPExecutor:
    @staticmethod
    def execute(request, base_url, timeout, retry, variables):
        results = []
        addresses = request.get('address', [])
        if isinstance(addresses, str): addresses = [addresses]
        
        payloads = request.get('inputs', [])
        if isinstance(payloads, dict): payloads = [payloads]
        
        matchers = request.get('matchers', [])
        matchers_condition = request.get('matchers-condition', 'and')
        read_size = request.get('read-size', 1024)
        
        for address in addresses:
            address = DynamicVariableGenerator.replace_all(str(address), variables)
            try:
                if ':' in address:
                    host, port_str = address.rsplit(':', 1)
                    port = int(port_str)
                else:
                    host, port = address, 80
            except: continue
            
            for payload_data in payloads:
                data = DynamicVariableGenerator.replace_all(str(payload_data.get('data', '')), variables)
                
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(timeout)
                    sock.connect((host, port))
                    
                    if data:
                        if data.startswith('0x'): sock.send(bytes.fromhex(data[2:]))
                        else: sock.send(data.encode('utf-8', errors='ignore'))
                    
                    response_bytes = sock.recv(read_size)
                    response_text = response_bytes.decode('utf-8', errors='ignore')
                    sock.close()
                    
                    matched, details = AdvancedMatchers.check_all(
                        matchers, response_text, {}, 0, matchers_condition, response_bytes
                    )
                    
                    if matched:
                        results.append({
                            'protocol': 'TCP', 'url': f"{host}:{port}", 'status': 0,
                            'response': response_text[:1000], 'matched_details': details, 'extracted': {},
                        })
                except Exception as e: pass
        
        return results


class SSLExecutor:
    @staticmethod
    def execute(request, base_url, timeout, retry, variables):
        results = []
        addresses = request.get('address', [])
        if isinstance(addresses, str): addresses = [addresses]
        
        payloads = request.get('inputs', [])
        if isinstance(payloads, dict): payloads = [payloads]
        
        matchers = request.get('matchers', [])
        matchers_condition = request.get('matchers-condition', 'and')
        read_size = request.get('read-size', 1024)
        
        for address in addresses:
            address = DynamicVariableGenerator.replace_all(str(address), variables)
            try:
                if ':' in address:
                    host, port_str = address.rsplit(':', 1)
                    port = int(port_str)
                else:
                    host, port = address, 443
            except: continue
            
            for payload_data in payloads:
                data = DynamicVariableGenerator.replace_all(str(payload_data.get('data', '')), variables)
                
                try:
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(timeout)
                    ssl_sock = context.wrap_socket(sock, server_hostname=host)
                    ssl_sock.connect((host, port))
                    
                    if data:
                        if data.startswith('0x'): ssl_sock.send(bytes.fromhex(data[2:]))
                        else: ssl_sock.send(data.encode('utf-8', errors='ignore'))
                    
                    response_bytes = ssl_sock.recv(read_size)
                    response_text = response_bytes.decode('utf-8', errors='ignore')
                    ssl_sock.close()
                    
                    matched, details = AdvancedMatchers.check_all(
                        matchers, response_text, {}, 0, matchers_condition, response_bytes
                    )
                    
                    if matched:
                        results.append({
                            'protocol': 'SSL', 'url': f"{host}:{port}", 'status': 0,
                            'response': response_text[:1000], 'matched_details': details, 'extracted': {},
                        })
                except: pass
        
        return results


class NetworkExecutor:
    @staticmethod
    def execute(request, base_url, timeout, retry, variables):
        return TCPExecutor.execute(request, base_url, timeout, retry, variables)


class DNSExecutor:
    @staticmethod
    def execute(request, base_url, timeout, retry, variables):
        results = []
        connections = request.get('connections', [])
        if isinstance(connections, dict): connections = [connections]
        
        matchers = request.get('matchers', [])
        matchers_condition = request.get('matchers-condition', 'and')
        
        for conn in connections:
            address = DynamicVariableGenerator.replace_all(str(conn.get('address', '')), variables)
            try:
                if ':' in address:
                    host, port_str = address.rsplit(':', 1)
                    port = int(port_str)
                else:
                    host, port = address, 53
            except: continue
            
            query_type = conn.get('type', 'A')
            query_name = DynamicVariableGenerator.replace_all(conn.get('name', '{{Hostname}}'), variables)
            
            try:
                transaction_id = random.randint(0, 65535)
                header = struct.pack('>HHHHHH', transaction_id, 0x0100, 1, 0, 0, 0)
                
                question = b''
                for label in query_name.split('.'):
                    question += bytes([len(label)]) + label.encode()
                question += b'\x00'
                
                qtypes = {'A': 1, 'AAAA': 28, 'MX': 15, 'TXT': 16, 'NS': 2, 'CNAME': 5}
                qtype = qtypes.get(query_type.upper(), 1)
                question += struct.pack('>HH', qtype, 1)
                
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(timeout)
                sock.sendto(header + question, (host, port))
                
                data, addr = sock.recvfrom(1024)
                response_text = f"DNS Query: {query_name} ({query_type})\n"
                response_text += f"Response from: {addr[0]}:{addr[1]}\n"
                response_text += f"Response size: {len(data)} bytes\n"
                response_text += f"Raw response (hex): {data.hex()}\n"
                sock.close()
                
                matched, details = AdvancedMatchers.check_all(
                    matchers, response_text, {}, 0, matchers_condition, data
                )
                
                if matched:
                    results.append({
                        'protocol': 'DNS', 'url': f"{host}:{port}", 'status': 0,
                        'response': response_text[:1000], 'matched_details': details, 'extracted': {},
                    })
            except: pass
        
        return results


# ============================================================================
# ✅ NUCLEI SCANNER (UI) - MULTI-TARGET + WAF DETECTION
# ============================================================================
class NucleiScanner:
    """Nuclei-style Vulnerability Scanner dengan Multi-Target & WAF Detection"""
    
    def __init__(self, parent):
        self.parent = parent
        self.is_scanning = False
        self.cve_db = CVEDatabase()
        self.all_results = []
        self.build_ui()
    
    def build_ui(self):
        main_paned = tk.PanedWindow(self.parent, orient=tk.VERTICAL, 
                                   bg="#000000", sashwidth=6, sashrelief=tk.RAISED,
                                   sashpad=2, borderwidth=0)
        main_paned.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        top_frame = tk.Frame(main_paned, bg="#000000")
        main_paned.add(top_frame, minsize=400, stretch="never")
        
        # =========================================================================
        # TEMPLATE SOURCE SELECTION
        # =========================================================================
        frame_source = tk.LabelFrame(top_frame, text=" Template Source ", 
                                     bg="#000000", fg="#00ff00", font=("Consolas", 10, "bold"))
        frame_source.pack(pady=5, fill=tk.X, padx=10)
        
        self.template_source = tk.StringVar(value="local")
        self.use_cves_json_var = tk.BooleanVar(value=True)
        
        source_inner = tk.Frame(frame_source, bg="#000000")
        source_inner.pack(fill=tk.X, padx=10, pady=5)
        
        tk.Radiobutton(source_inner, text="Local Templates (cve/)", 
                       variable=self.template_source, value="local",
                       bg="#000000", fg="#00ff00", selectcolor="#0a0a0a",
                       activebackground="#000000", activeforeground="#00ff00",
                       command=self.on_template_source_change,
                       font=("Consolas", 9, "bold")).pack(side=tk.LEFT, padx=5)
        
        tk.Radiobutton(source_inner, text="Full CVE (nuclei-templates)", 
                       variable=self.template_source, value="full",
                       bg="#000000", fg="#ff8c00", selectcolor="#0a0a0a",
                       activebackground="#000000", activeforeground="#ff8c00",
                       command=self.on_template_source_change,
                       font=("Consolas", 9, "bold")).pack(side=tk.LEFT, padx=5)
        
        self.frame_local_cve_path = tk.Frame(frame_source, bg="#000000")
        
        local_row1 = tk.Frame(self.frame_local_cve_path, bg="#000000")
        local_row1.pack(fill=tk.X, padx=10, pady=2)
        
        tk.Label(local_row1, text="Local Path:", bg="#000000", fg="#00ff00", 
                 font=("Consolas", 8)).pack(side=tk.LEFT, padx=5)
        
        self.entry_local_cve_path = tk.Entry(local_row1, bg="#0a0a0a", fg="#00ff00", 
                                            insertbackground="#00ff00", font=("Consolas", 8), 
                                            relief=tk.FLAT)
        self.entry_local_cve_path.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, ipady=2)
        self.entry_local_cve_path.insert(0, self.cve_db.cve_folder)
        
        btn_browse_local = tk.Button(local_row1, text="Browse", 
                                     command=self.browse_local_cve_path,
                                     bg="#1e1e1e", fg="#00ff00", relief=tk.FLAT, 
                                     font=("Consolas", 8))
        btn_browse_local.pack(side=tk.LEFT, padx=5)
        
        btn_reload_local = tk.Button(local_row1, text="Reload", 
                                     command=self.reload_templates,
                                     bg="#006400", fg="white", relief=tk.FLAT, 
                                     font=("Consolas", 8, "bold"))
        btn_reload_local.pack(side=tk.LEFT, padx=5)
        
        self.frame_full_cve_path = tk.Frame(frame_source, bg="#000000")
        
        path_row1 = tk.Frame(self.frame_full_cve_path, bg="#000000")
        path_row1.pack(fill=tk.X, padx=10, pady=2)
        
        tk.Label(path_row1, text="Full CVE Path:", bg="#000000", fg="#00ffff", 
                 font=("Consolas", 8)).pack(side=tk.LEFT, padx=5)
        
        self.entry_full_cve_path = tk.Entry(path_row1, bg="#0a0a0a", fg="#00ffff", 
                                            insertbackground="#00ffff", font=("Consolas", 8), 
                                            relief=tk.FLAT)
        self.entry_full_cve_path.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, ipady=2)
        
        detected_path = find_nuclei_templates_path()
        if detected_path:
            self.entry_full_cve_path.insert(0, detected_path)
        
        btn_browse_cve = tk.Button(path_row1, text="Browse", 
                                   command=self.browse_full_cve_path,
                                   bg="#1e1e1e", fg="#00ffff", relief=tk.FLAT, 
                                   font=("Consolas", 8))
        btn_browse_cve.pack(side=tk.LEFT, padx=5)
        
        btn_reload_full = tk.Button(path_row1, text="Reload", 
                                    command=self.reload_templates,
                                    bg="#006400", fg="white", relief=tk.FLAT, 
                                    font=("Consolas", 8, "bold"))
        btn_reload_full.pack(side=tk.LEFT, padx=5)
        
        path_row2 = tk.Frame(self.frame_full_cve_path, bg="#000000")
        path_row2.pack(fill=tk.X, padx=10, pady=2)
        
        tk.Checkbutton(path_row2, text="Use cves.json (FAST indexing - JSONL supported)", 
                       variable=self.use_cves_json_var,
                       bg="#000000", fg="#ffff00", selectcolor="#0a0a0a",
                       activebackground="#000000", activeforeground="#ffff00",
                       font=("Consolas", 8, "bold")).pack(side=tk.LEFT, padx=5)
        
        # =========================================================================
        # TARGET MODE SELECTION
        # =========================================================================
        frame_target = tk.LabelFrame(top_frame, text=" Target Mode ", 
                                     bg="#000000", fg="#00ff00", font=("Consolas", 10, "bold"))
        frame_target.pack(pady=5, fill=tk.X, padx=10)
        
        self.target_mode = tk.StringVar(value="single")
        
        target_mode_inner = tk.Frame(frame_target, bg="#000000")
        target_mode_inner.pack(fill=tk.X, padx=10, pady=5)
        
        tk.Label(target_mode_inner, text="Mode:", bg="#000000", fg="#00ff00", 
                font=("Consolas", 9, "bold")).pack(side=tk.LEFT, padx=5)
        
        tk.Radiobutton(target_mode_inner, text="Single URL", 
                       variable=self.target_mode, value="single",
                       bg="#000000", fg="#00ff00", selectcolor="#0a0a0a",
                       activebackground="#000000", activeforeground="#00ff00",
                       command=self.toggle_target_mode,
                       font=("Consolas", 9)).pack(side=tk.LEFT, padx=5)
        
        tk.Radiobutton(target_mode_inner, text="Multiple URLs (File .txt)", 
                       variable=self.target_mode, value="multi",
                       bg="#000000", fg="#ff8c00", selectcolor="#0a0a0a",
                       activebackground="#000000", activeforeground="#ff8c00",
                       command=self.toggle_target_mode,
                       font=("Consolas", 9)).pack(side=tk.LEFT, padx=5)
        
        self.frame_single_target = tk.Frame(frame_target, bg="#000000")
        
        tk.Label(self.frame_single_target, text="Target URL:", bg="#000000", fg="#00ff00", 
                font=("Consolas", 9, "bold")).pack(side=tk.LEFT, padx=5)
        
        self.entry_url = tk.Entry(self.frame_single_target, bg="#0a0a0a", fg="#00ff00", 
                                 insertbackground="#00ff00", relief=tk.FLAT, 
                                 font=("Consolas", 10))
        self.entry_url.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, ipady=5)
        self.entry_url.insert(0, "http://target.com")
        
        self.frame_multi_target = tk.Frame(frame_target, bg="#000000")
        
        tk.Label(self.frame_multi_target, text="Targets File:", bg="#000000", fg="#ff8c00", 
                font=("Consolas", 9, "bold")).pack(side=tk.LEFT, padx=5)
        
        self.entry_targets_file = tk.Entry(self.frame_multi_target, bg="#0a0a0a", fg="#ff8c00", 
                                           insertbackground="#ff8c00", relief=tk.FLAT, 
                                           font=("Consolas", 10))
        self.entry_targets_file.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, ipady=5)
        
        btn_browse_targets = tk.Button(self.frame_multi_target, text="Browse", 
                                       command=self.browse_targets_file,
                                       bg="#1e1e1e", fg="#ff8c00", relief=tk.FLAT, 
                                       font=("Consolas", 9, "bold"))
        btn_browse_targets.pack(side=tk.LEFT, padx=5)
        
        btn_count_targets = tk.Button(self.frame_multi_target, text="Count", 
                                      command=self.count_targets,
                                      bg="#4a4a00", fg="#ffff00", relief=tk.FLAT, 
                                      font=("Consolas", 9, "bold"))
        btn_count_targets.pack(side=tk.LEFT, padx=5)
        
        # =========================================================================
        # ACTION BUTTONS
        # =========================================================================
        frame_url = tk.Frame(top_frame, bg="#000000")
        frame_url.pack(pady=10, fill=tk.X, padx=10)
        
        self.btn_scan = tk.Button(
            frame_url, text="Start Scan", command=self.start_scan,
            bg="#8b0000", fg="white", activebackground="#b22222",
            font=("Consolas", 10, "bold"), relief=tk.FLAT
        )
        self.btn_scan.pack(side=tk.LEFT, padx=5, ipady=2)
        
        self.btn_stop = tk.Button(
            frame_url, text="Stop", command=self.stop_scan, state=tk.DISABLED,
            bg="#333333", fg="white", activebackground="#555555", relief=tk.FLAT
        )
        self.btn_stop.pack(side=tk.LEFT, padx=5, ipady=2)
        
        self.btn_export = tk.Button(
            frame_url, text="Export", command=self.export_results,
            bg="#006400", fg="white", activebackground="#008000", relief=tk.FLAT
        )
        self.btn_export.pack(side=tk.LEFT, padx=5, ipady=2)
        
        # =========================================================================
        # INFO PANEL
        # =========================================================================
        stats = self.cve_db.get_stats()
        frame_info = tk.Frame(top_frame, bg="#000000")
        frame_info.pack(pady=5, fill=tk.X, padx=10)
        
        waf_status = "✓ WAF Module Loaded" if WAF_MODULE_AVAILABLE else "✗ WAF Module Not Found"
        info_text = f"Source: {stats['source']} | {waf_status}"
        tk.Label(frame_info, text=info_text, font=("Consolas", 8), 
                fg="#00ffff", bg="#000000", anchor="w").pack(fill=tk.X)
        
        count_text = f"Loaded {stats['total']} templates | "
        count_text += " | ".join([f"{s.upper()}: {stats['by_severity'][s]}" 
                                  for s in self.cve_db.severity_folders])
        if stats['errors'] > 0:
            count_text += f" | {stats['errors']} error(s)"
        
        tk.Label(frame_info, text=count_text, font=("Consolas", 9), 
                fg="#00ff00", bg="#000000", anchor="w").pack(fill=tk.X)
        
        features_text = "Features: WAF Detection | Ultra Anti-FP | Multi-Target | JSONL | Progress Bar"
        tk.Label(frame_info, text=features_text, font=("Consolas", 8), 
                fg="#ff00ff", bg="#000000", anchor="w").pack(fill=tk.X)
        
        # =========================================================================
        # PROTOCOL & SEVERITY FILTERS
        # =========================================================================
        frame_protocol = tk.LabelFrame(top_frame, text=" Protocol Filter ", 
                                      bg="#000000", fg="#00ff00", font=("Consolas", 10))
        frame_protocol.pack(pady=5, fill=tk.X, padx=10)
        
        self.protocol_vars = {
            'http': tk.BooleanVar(value=True),
            'tcp': tk.BooleanVar(value=True),
            'ssl': tk.BooleanVar(value=True),
            'network': tk.BooleanVar(value=True),
            'dns': tk.BooleanVar(value=True),
        }
        
        protocol_colors = {
            'http': '#00ff00', 'tcp': '#00ffff', 'ssl': '#ffff00',
            'network': '#ff00ff', 'dns': '#ff8c00',
        }
        
        for protocol in ['http', 'tcp', 'ssl', 'network', 'dns']:
            chk = tk.Checkbutton(
                frame_protocol, text=protocol.upper(),
                variable=self.protocol_vars[protocol],
                bg="#000000", fg=protocol_colors[protocol], selectcolor="#0a0a0a",
                font=("Consolas", 9, "bold")
            )
            chk.pack(side=tk.LEFT, padx=5)
        
        frame_severity = tk.LabelFrame(top_frame, text=" Severity Filter ", 
                                      bg="#000000", fg="#00ff00", font=("Consolas", 10))
        frame_severity.pack(pady=5, fill=tk.X, padx=10)
        
        self.severity_vars = {
            'critical': tk.BooleanVar(value=True),
            'high': tk.BooleanVar(value=True),
            'medium': tk.BooleanVar(value=True),
            'low': tk.BooleanVar(value=False),
            'info': tk.BooleanVar(value=False),
        }
        
        severity_colors = {
            'critical': '#ff0000', 'high': '#ff8c00', 'medium': '#ffff00',
            'low': '#00ff00', 'info': '#00ffff',
        }
        
        for severity in ['critical', 'high', 'medium', 'low', 'info']:
            count = stats['by_severity'].get(severity, 0)
            chk = tk.Checkbutton(
                frame_severity, text=f"{severity.upper()} ({count})",
                variable=self.severity_vars[severity],
                bg="#000000", fg=severity_colors[severity], selectcolor="#0a0a0a",
                font=("Consolas", 9, "bold")
            )
            chk.pack(side=tk.LEFT, padx=5)
        
        # =========================================================================
        # OPTIONS
        # =========================================================================
        frame_options = tk.Frame(top_frame, bg="#000000")
        frame_options.pack(pady=5, fill=tk.X, padx=10)
        
        self.retry_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            frame_options, text="Retry on Timeout", variable=self.retry_var,
            bg="#000000", fg="#00ff00", selectcolor="#0a0a0a", font=("Consolas", 9)
        ).pack(side=tk.LEFT, padx=5)
        
        tk.Label(frame_options, text="Timeout:", bg="#000000", fg="#00ff00", 
                font=("Consolas", 9)).pack(side=tk.LEFT, padx=5)
        self.entry_timeout = tk.Entry(frame_options, width=5, bg="#0a0a0a", fg="#00ff00", 
                                     insertbackground="#00ff00", font=("Consolas", 9))
        self.entry_timeout.pack(side=tk.LEFT, padx=5)
        self.entry_timeout.insert(0, "10")
        
        tk.Label(frame_options, text="Threads:", bg="#000000", fg="#00ff00", 
                font=("Consolas", 9)).pack(side=tk.LEFT, padx=5)
        self.entry_threads = tk.Entry(frame_options, width=5, bg="#0a0a0a", fg="#00ff00", 
                                     insertbackground="#00ff00", font=("Consolas", 9))
        self.entry_threads.pack(side=tk.LEFT, padx=5)
        self.entry_threads.insert(0, "10")

        # =========================================================================
        # PROGRESS BAR & ETA
        # =========================================================================
        frame_progress = tk.Frame(top_frame, bg="#000000")
        frame_progress.pack(pady=5, fill=tk.X, padx=10)
        
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(frame_progress, orient=tk.HORIZONTAL, 
                                            variable=self.progress_var, maximum=100, 
                                            style="Custom.Horizontal.TProgressbar")
        self.progress_bar.pack(fill=tk.X, side=tk.LEFT, expand=True, padx=(0, 10), ipady=4)
        
        self.lbl_progress = tk.Label(frame_progress, text="Progress: 0%", 
                                     font=("Consolas", 9, "bold"), fg="#00ffff", bg="#000000")
        self.lbl_progress.pack(side=tk.RIGHT)
        
        style = ttk.Style()
        style.theme_use('default')
        style.configure("Custom.Horizontal.TProgressbar", 
                        troughcolor='#1e1e1e', background='#00ff00', 
                        thickness=12, borderwidth=0, lightcolor='#00ff00', darkcolor='#00ff00')
        
        # =========================================================================
        # RESULTS PANED WINDOW
        # =========================================================================
        results_paned = tk.PanedWindow(top_frame, orient=tk.VERTICAL, 
                                      bg="#000000", sashwidth=6, sashrelief=tk.RAISED,
                                      sashpad=2, borderwidth=0)
        results_paned.pack(fill=tk.BOTH, expand=True, pady=(0, 5), padx=10)
        
        frame_results = tk.LabelFrame(results_paned, 
                                     text=" Vulnerability Results (Double-click to copy URL, Right-click for menu) ", 
                                     bg="#000000", fg="#00ff00", font=("Consolas", 10, "bold"),
                                     bd=2, relief=tk.GROOVE)
        results_paned.add(frame_results, minsize=200, height=300)
        
        tree_container = tk.Frame(frame_results, bg="#0a0a0a")
        tree_container.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        columns = ("target", "protocol", "template", "severity", "name", "matched", "details")
        
        self.tree = ttk.Treeview(tree_container, columns=columns, show="headings", style="Treeview")
        self.tree.heading("target", text="Target")
        self.tree.heading("protocol", text="Protocol")
        self.tree.heading("template", text="Template ID")
        self.tree.heading("severity", text="Severity")
        self.tree.heading("name", text="Name")
        self.tree.heading("matched", text="Matched URL / Address")
        self.tree.heading("details", text="Details")
        
        self.tree.column("target", width=150, anchor="w")
        self.tree.column("protocol", width=70, anchor="center")
        self.tree.column("template", width=160, anchor="w")
        self.tree.column("severity", width=70, anchor="center")
        self.tree.column("name", width=200, anchor="w")
        self.tree.column("matched", width=400, anchor="w")
        self.tree.column("details", width=250, anchor="w")
        
        scrollbar_v = ttk.Scrollbar(tree_container, orient=tk.VERTICAL, command=self.tree.yview)
        scrollbar_h = ttk.Scrollbar(tree_container, orient=tk.HORIZONTAL, command=self.tree.xview)
        
        self.tree.configure(yscrollcommand=scrollbar_v.set, xscrollcommand=scrollbar_h.set)
        
        self.tree.grid(row=0, column=0, sticky="nsew")
        scrollbar_v.grid(row=0, column=1, sticky="ns")
        scrollbar_h.grid(row=1, column=0, sticky="ew")
        
        tree_container.grid_rowconfigure(0, weight=1)
        tree_container.grid_columnconfigure(0, weight=1)
        
        style.configure("Treeview", background="#0a0a0a", foreground="#00ff00", 
                       fieldbackground="#0a0a0a", font=("Consolas", 9), rowheight=25)
        style.configure("Treeview.Heading", background="#1e1e1e", foreground="#ffffff", 
                       font=("Consolas", 9, "bold"))
        style.map("Treeview", background=[('selected', '#333333')], 
                 foreground=[('selected', '#00ffff')])
        
        self.tree.tag_configure('critical', background='#4a0000', foreground='#ff6666')
        self.tree.tag_configure('high', background='#4a2a00', foreground='#ffaa66')
        self.tree.tag_configure('medium', background='#4a4a00', foreground='#ffff66')
        self.tree.tag_configure('low', background='#004a00', foreground='#66ff66')
        self.tree.tag_configure('info', background='#00004a', foreground='#66ffff')
        
        self.tree.bind("<Double-1>", self.on_tree_double_click)
        self.tree.bind("<Button-3>", self.on_tree_right_click)
        self.tree.bind("<<TreeviewSelect>>", self.on_tree_select)
        
        self.context_menu = tk.Menu(self.parent, tearoff=0, bg="#1e1e1e", fg="#00ff00",
                                   activebackground="#333333", activeforeground="#00ff00")
        self.context_menu.add_command(label="Copy Full URL", command=self.copy_selected_url)
        self.context_menu.add_command(label="Copy All Details", command=self.copy_all_details)
        self.context_menu.add_command(label="Copy Full Response", command=self.copy_full_response)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="Clear Results", command=self.clear_results)
        
        frame_details = tk.LabelFrame(results_paned, 
                                     text=" Full Details (Click row to view) ", 
                                     bg="#000000", fg="#00ffff", font=("Consolas", 10, "bold"),
                                     bd=2, relief=tk.GROOVE)
        results_paned.add(frame_details, minsize=150, height=250)
        
        details_container = tk.Frame(frame_details, bg="#0a0a0a")
        details_container.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        self.txt_full_details = tk.Text(details_container, wrap=tk.NONE, 
                                       bg="#1e1e1e", fg="#00ffff", 
                                       insertbackground="#00ffff", 
                                       font=("Consolas", 10), relief=tk.FLAT, bd=0,
                                       selectbackground="#333333", selectforeground="#00ffff",
                                       padx=10, pady=10)
        
        scrollbar_details_v = ttk.Scrollbar(details_container, orient=tk.VERTICAL, 
                                           command=self.txt_full_details.yview)
        scrollbar_details_h = ttk.Scrollbar(details_container, orient=tk.HORIZONTAL, 
                                           command=self.txt_full_details.xview)
        
        self.txt_full_details.configure(yscrollcommand=scrollbar_details_v.set,
                                       xscrollcommand=scrollbar_details_h.set)
        
        self.txt_full_details.grid(row=0, column=0, sticky="nsew")
        scrollbar_details_v.grid(row=0, column=1, sticky="ns")
        scrollbar_details_h.grid(row=1, column=0, sticky="ew")
        
        details_container.grid_rowconfigure(0, weight=1)
        details_container.grid_columnconfigure(0, weight=1)
        
        self.lbl_status = tk.Label(top_frame, text="Status: Ready", 
                                  font=("Consolas", 10, "bold"), fg="#00ff00", bg="#000000")
        self.lbl_status.pack(anchor="w", padx=10, pady=5)
        
        self.on_template_source_change()
    
    def toggle_target_mode(self):
        if self.target_mode.get() == "multi":
            self.frame_single_target.pack_forget()
            self.frame_multi_target.pack(fill=tk.X, padx=10, pady=2)
        else:
            self.frame_multi_target.pack_forget()
            self.frame_single_target.pack(fill=tk.X, padx=10, pady=2)
    
    def browse_targets_file(self):
        path = filedialog.askopenfilename(
            title="Select Targets File (.txt)",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        if path:
            self.entry_targets_file.delete(0, tk.END)
            self.entry_targets_file.insert(0, path)
    
    def count_targets(self):
        filepath = self.entry_targets_file.get().strip()
        if not filepath:
            messagebox.showwarning("Warning", "File path kosong!")
            return
        
        if not os.path.exists(filepath):
            messagebox.showerror("Error", f"File tidak ditemukan:\n{filepath}")
            return
        
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                lines = [line.strip() for line in f 
                        if line.strip() and not line.strip().startswith('#')]
            
            messagebox.showinfo("Target Count", 
                               f"File: {os.path.basename(filepath)}\n\n"
                               f"Total valid URLs: {len(lines)}")
        except Exception as e:
            messagebox.showerror("Error", f"Gagal membaca file:\n{e}")
    
    def get_targets(self):
        if self.target_mode.get() == "multi":
            filepath = self.entry_targets_file.get().strip()
            if not filepath:
                return [], "File path kosong!"
            if not os.path.exists(filepath):
                return [], f"File tidak ditemukan:\n{filepath}"
            
            try:
                with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                    targets = []
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith('#'):
                            continue
                        
                        if not line.startswith('http://') and not line.startswith('https://'):
                            line = 'https://' + line
                        
                        targets.append(line)
                
                if not targets:
                    return [], "File kosong atau tidak ada URL valid!"
                
                return targets, None
            except Exception as e:
                return [], f"Error membaca file:\n{e}"
        else:
            url = self.entry_url.get().strip()
            if not url:
                return [], "Target URL kosong!"
            
            if not url.startswith('http://') and not url.startswith('https://'):
                url = 'https://' + url
            
            return [url], None
    
    def on_template_source_change(self):
        self.frame_local_cve_path.pack_forget()
        self.frame_full_cve_path.pack_forget()
        
        if self.template_source.get() == "full":
            self.frame_full_cve_path.pack(fill=tk.X, padx=10, pady=5)
        else:
            self.frame_local_cve_path.pack(fill=tk.X, padx=10, pady=5)
        
        self.reload_templates(silent=True)
    
    def browse_local_cve_path(self):
        path = filedialog.askdirectory(title="Select Local CVE Folder (cve/)")
        if path:
            self.entry_local_cve_path.delete(0, tk.END)
            self.entry_local_cve_path.insert(0, path)
    
    def browse_full_cve_path(self):
        path = filedialog.askdirectory(title="Select nuclei-templates Folder")
        if path:
            self.entry_full_cve_path.delete(0, tk.END)
            self.entry_full_cve_path.insert(0, path)
    
    def reload_templates(self, silent=False):
        use_full = self.template_source.get() == "full"
        
        if use_full:
            full_path = self.entry_full_cve_path.get().strip()
            use_cves_json = self.use_cves_json_var.get()
            cve_folder = None
        else:
            full_path = None
            use_cves_json = False
            cve_folder = self.entry_local_cve_path.get().strip()
        
        if not silent:
            self.lbl_status.config(text="Status: Reloading templates...")
            self.parent.update()
        
        start_time = time.time()
        self.cve_db.reload(
            use_full_cve=use_full, 
            full_cve_path=full_path, 
            use_cves_json=use_cves_json,
            cve_folder=cve_folder
        )
        elapsed = time.time() - start_time
        
        stats = self.cve_db.get_stats()
        
        if not silent:
            messagebox.showinfo("Reload Complete", 
                               f"Templates reloaded successfully!\n\n"
                               f"Source: {stats['source']}\n"
                               f"Total: {stats['total']} templates\n"
                               f"Load Time: {elapsed:.2f} seconds\n"
                               f"Errors: {stats['errors']}")
        
        self.lbl_status.config(text=f"Status: Ready - {stats['total']} templates loaded in {elapsed:.2f}s")
    
    def copy_selected_url(self):
        item = self.tree.selection()[0] if self.tree.selection() else None
        if item:
            values = self.tree.item(item, 'values')
            if len(values) >= 6:
                url = values[5]
                self.parent.clipboard_clear()
                self.parent.clipboard_append(url)
                messagebox.showinfo("Copied", f"URL copied to clipboard:\n\n{url}")
    
    def copy_all_details(self):
        item = self.tree.selection()[0] if self.tree.selection() else None
        if item:
            values = self.tree.item(item, 'values')
            if len(values) >= 7:
                details = f"""Target: {values[0]}
Protocol: {values[1]}
Template: {values[2]}
Severity: {values[3]}
Name: {values[4]}
URL: {values[5]}
Details: {values[6]}"""
                self.parent.clipboard_clear()
                self.parent.clipboard_append(details)
                messagebox.showinfo("Copied", "All details copied!")
    
    def copy_full_response(self):
        item = self.tree.selection()[0] if self.tree.selection() else None
        if item:
            values = self.tree.item(item, 'values')
            for res in self.all_results:
                if (res.get('template') == values[2] and 
                    res.get('url') == values[5]):
                    self.parent.clipboard_clear()
                    self.parent.clipboard_append(res.get('response', ''))
                    messagebox.showinfo("Copied", "Full response copied!")
                    return
    
    def clear_results(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.txt_full_details.delete("1.0", tk.END)
        self.all_results = []
    
    def export_results(self):
        if not self.all_results:
            messagebox.showwarning("Warning", "Tidak ada hasil untuk di-export!")
            return
        
        try:
            file_path = filedialog.asksaveasfilename(
                defaultextension=".txt",
                filetypes=[("Text files", "*.txt"), ("JSON files", "*.json"), ("All files", "*.*")],
                title="Export Nuclei Results"
            )
            
            if not file_path: return
            
            if file_path.endswith('.json'):
                with open(file_path, 'w', encoding='utf-8') as f:
                    json.dump(self.all_results, f, indent=2)
            else:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write("="*80 + "\n")
                    f.write("NUCLEI VULNERABILITY SCAN RESULTS\n")
                    f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write("="*80 + "\n\n")
                    f.write(f"Target Mode: {'Multiple URLs' if self.target_mode.get() == 'multi' else 'Single URL'}\n")
                    f.write(f"WAF Module: {'Loaded' if WAF_MODULE_AVAILABLE else 'Not Found'}\n")
                    f.write(f"Total Findings: {len(self.all_results)}\n")
                    f.write("="*80 + "\n\n")
                    
                    for i, res in enumerate(self.all_results, 1):
                        target_url = res.get('target_url', res.get('url', 'N/A'))
                        f.write(f"[{i}] {res.get('template', 'N/A')}\n")
                        f.write(f"    Target: {target_url}\n")
                        f.write(f"    Protocol: {res.get('protocol', 'N/A')}\n")
                        f.write(f"    Severity: {res.get('severity', 'N/A').upper()}\n")
                        f.write(f"    Name: {res.get('name', 'N/A')}\n")
                        f.write(f"    URL: {res.get('url', 'N/A')}\n")
                        if res.get('waf_detected'):
                            f.write(f"    WAF Detected: {res.get('waf_detected')}\n")
                        f.write(f"    Details: {' | '.join(res.get('matched_details', []))}\n")
                        f.write(f"    Response (truncated):\n{res.get('response', 'N/A')[:500]}\n")
                        f.write("-"*80 + "\n")
            
            messagebox.showinfo("Success", f"Results exported to:\n{file_path}")
        
        except Exception as e:
            messagebox.showerror("Error", f"Gagal export: {str(e)}")
    
    def on_tree_double_click(self, event):
        item = self.tree.selection()[0] if self.tree.selection() else None
        if item: self.copy_selected_url()
    
    def on_tree_right_click(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            try:
                self.context_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.context_menu.grab_release()
    
    def on_tree_select(self, event):
        item = self.tree.selection()[0] if self.tree.selection() else None
        if item:
            values = self.tree.item(item, 'values')
            if len(values) >= 7:
                full_data = None
                for res in self.all_results:
                    if (res.get('template') == values[2] and 
                        res.get('url') == values[5]):
                        full_data = res
                        break
                
                if full_data:
                    extracted_str = ""
                    if full_data.get('extracted'):
                        extracted_str = "\n\nEXTRACTED DATA:\n"
                        for key, vals in full_data['extracted'].items():
                            extracted_str += f"  {key}: {', '.join(str(v) for v in vals)}\n"
                    
                    headers_str = ""
                    if full_data.get('response_headers'):
                        headers_str = "\n\nRESPONSE HEADERS:\n"
                        for k, v in full_data['response_headers'].items():
                            headers_str += f"  {k}: {v}\n"
                    
                    waf_str = ""
                    if full_data.get('waf_detected'):
                        waf_str = f"\nWAF Detected: {full_data.get('waf_detected')}\n"
                    
                    target_url = full_data.get('target_url', values[0])
                    
                    details_text = f"""
{'='*80}
VULNERABILITY DETAILS
{'='*80}

Target:     {target_url}
Protocol:   {values[1]}
Template:   {values[2]}
Severity:   {values[3]}
Name:       {values[4]}

Matched URL/Address:
{values[5]}

Detection Details:
{values[6]}
{waf_str}{extracted_str}{headers_str}
{'='*80}
FULL RESPONSE (truncated to 2000 chars):
{'='*80}
{full_data.get('response', 'No response data')}

{'='*80}
"""
                    self.txt_full_details.config(state=tk.NORMAL)
                    self.txt_full_details.delete("1.0", tk.END)
                    self.txt_full_details.insert(tk.END, details_text)
                    self.txt_full_details.config(state=tk.NORMAL)
    
    def execute_template(self, template, base_url, timeout, retry, enabled_protocols):
        all_results = []
        variables = DynamicVariableGenerator.generate(base_url)
        
        template.ensure_yaml_loaded()
        
        if template.parse_errors:
            return all_results
        
        template_vars = template.variables
        
        if 'http' in enabled_protocols:
            for request in template.http_requests:
                if not isinstance(request, dict): continue
                try:
                    results = HTTPExecutor.execute(
                        request, base_url, timeout, retry, variables,
                        template_variables=template_vars
                    )
                    for result in results:
                        result['template'] = template.id
                        result['severity'] = template.severity
                        result['name'] = template.name
                        all_results.append(result)
                except Exception as e:
                    print(f"[!] HTTP error: {e}")
        
        if 'tcp' in enabled_protocols:
            for request in template.tcp_requests:
                if not isinstance(request, dict): continue
                try:
                    results = TCPExecutor.execute(request, base_url, timeout, retry, variables)
                    for result in results:
                        result['template'] = template.id
                        result['severity'] = template.severity
                        result['name'] = template.name
                        all_results.append(result)
                except Exception as e:
                    print(f"[!] TCP error: {e}")
        
        if 'ssl' in enabled_protocols:
            for request in template.ssl_requests:
                if not isinstance(request, dict): continue
                try:
                    results = SSLExecutor.execute(request, base_url, timeout, retry, variables)
                    for result in results:
                        result['template'] = template.id
                        result['severity'] = template.severity
                        result['name'] = template.name
                        all_results.append(result)
                except Exception as e:
                    print(f"[!] SSL error: {e}")
        
        if 'network' in enabled_protocols:
            for request in template.network_requests:
                if not isinstance(request, dict): continue
                try:
                    results = NetworkExecutor.execute(request, base_url, timeout, retry, variables)
                    for result in results:
                        result['template'] = template.id
                        result['severity'] = template.severity
                        result['name'] = template.name
                        all_results.append(result)
                except Exception as e:
                    print(f"[!] Network error: {e}")
        
        if 'dns' in enabled_protocols:
            for request in template.dns_requests:
                if not isinstance(request, dict): continue
                try:
                    results = DNSExecutor.execute(request, base_url, timeout, retry, variables)
                    for result in results:
                        result['template'] = template.id
                        result['severity'] = template.severity
                        result['name'] = template.name
                        all_results.append(result)
                except Exception as e:
                    print(f"[!] DNS error: {e}")
        
        if 'http' in enabled_protocols:
            for request in template.raw_requests:
                if not isinstance(request, dict): continue
                http_request = {
                    'method': 'GET',
                    'path': [base_url],
                    'matchers': request.get('matchers', []),
                    'matchers-condition': request.get('matchers-condition', 'and')
                }
                try:
                    results = HTTPExecutor.execute(
                        http_request, base_url, timeout, retry, variables,
                        template_variables=template_vars
                    )
                    for result in results:
                        result['template'] = template.id
                        result['severity'] = template.severity
                        result['name'] = template.name
                        all_results.append(result)
                except Exception as e:
                    print(f"[!] Raw error: {e}")
        
        return all_results
    
    def scan_worker(self, targets, template_ids, timeout, retry, enabled_protocols):
        total_targets = len(targets)
        total_templates = len(template_ids)
        total_work = total_targets * total_templates
        
        scanned = 0
        start_time = time.time()
        
        for target_idx, target_url in enumerate(targets, 1):
            if not self.is_scanning:
                break
            
            self.parent.after(0, self.update_status, 
                            f"Scanning target {target_idx}/{total_targets}: {target_url}")
            
            for template_id in template_ids:
                if not self.is_scanning:
                    break
                
                template = self.cve_db.load_template(template_id)
                if not template:
                    scanned += 1
                    continue
                
                self.parent.after(0, self.update_status, 
                                f"[{target_idx}/{total_targets}] {template.id} - {target_url}")
                
                try:
                    results = self.execute_template(
                        template, target_url, timeout, retry, enabled_protocols
                    )
                    
                    for result in results:
                        result['target_index'] = target_idx
                        result['target_url'] = target_url
                        self.parent.after(0, self.add_result_to_table, result)
                        self.all_results.append(result)
                except Exception as e:
                    print(f"[!] Error scanning {template_id} on {target_url}: {e}")
                
                scanned += 1
                
                progress = (scanned / total_work) * 100 if total_work > 0 else 0
                elapsed = time.time() - start_time
                if scanned > 0:
                    eta = (elapsed / scanned) * (total_work - scanned)
                    eta_str = f"ETA: {int(eta//60)}m {int(eta%60)}s"
                else:
                    eta_str = "ETA: ..."
                
                self.parent.after(0, self.update_progress, progress, scanned, total_work, eta_str)
        
        self.is_scanning = False
        
        summary = (f"Scan completed. "
                  f"{total_targets} targets, {total_templates} templates. "
                  f"Found {len(self.all_results)} vulnerabilities.")
        
        self.parent.after(0, self.update_status, summary)
        self.parent.after(0, self.update_progress, 100, scanned, total_work, "Done!")
        self.parent.after(0, self.reset_buttons)

    def update_progress(self, progress, scanned, total, eta_str):
        self.progress_var.set(progress)
        self.lbl_progress.config(text=f"{progress:.1f}% ({scanned}/{total}) | {eta_str}")
    
    def add_result_to_table(self, result):
        target_url = result.get('target_url', '')
        try:
            parsed = urllib.parse.urlparse(target_url)
            target_display = parsed.netloc or target_url
        except:
            target_display = target_url[:30]
        
        protocol = result.get('protocol', 'HTTP')
        template = result.get('template', '')
        severity = result.get('severity', 'info').upper()
        name = str(result.get('name', ''))
        full_url = str(result.get('url', ''))
        details = ' | '.join(result.get('matched_details', []))
        
        item_id = self.tree.insert("", tk.END, values=(
            target_display, protocol, template, severity, name, full_url, details
        ), tags=(severity.lower(),))
        
        self.tree.see(item_id)
    
    def update_status(self, text):
        self.lbl_status.config(text=f"Status: {text}")
    
    def get_selected_severities(self):
        return [sev for sev, var in self.severity_vars.items() if var.get()]
    
    def get_selected_protocols(self):
        return [proto for proto, var in self.protocol_vars.items() if var.get()]
    
    def start_scan(self):
        targets, error = self.get_targets()
        if error:
            messagebox.showwarning("Peringatan", error)
            return
        
        severities = self.get_selected_severities()
        if not severities:
            messagebox.showwarning("Peringatan", "Pilih minimal satu severity!")
            return
        
        protocols = self.get_selected_protocols()
        if not protocols:
            messagebox.showwarning("Peringatan", "Pilih minimal satu protocol!")
            return
        
        template_ids = self.cve_db.get_all_template_ids(severities)
        
        if not template_ids:
            messagebox.showinfo("Info", "Tidak ada template yang cocok.")
            return
        
        try:
            timeout = float(self.entry_timeout.get())
            threads = int(self.entry_threads.get())
            retry = self.retry_var.get()
        except ValueError:
            messagebox.showerror("Error", "Input tidak valid!")
            return
        
        total_targets = len(targets)
        total_templates = len(template_ids)
        total_work = total_targets * total_templates
        
        if total_targets > 1:
            confirm = messagebox.askyesno(
                "Multi-Target Scan",
                f"Anda akan scan {total_targets} targets dengan {total_templates} templates.\n\n"
                f"Total pekerjaan: {total_work:,} jobs\n\n"
                f"Lanjutkan?"
            )
            if not confirm:
                return
        
        self.is_scanning = True
        self.btn_scan.config(state=tk.DISABLED)
        self.btn_stop.config(state=tk.NORMAL)
        
        self.progress_var.set(0)
        self.lbl_progress.config(text="Progress: 0% (0/0) | Starting...")
        
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.all_results = []
        self.txt_full_details.delete("1.0", tk.END)
        
        self.update_status(f"Starting scan: {total_targets} targets x {total_templates} templates = {total_work:,} jobs")
        
        t = threading.Thread(target=self.scan_worker, 
                           args=(targets, template_ids, timeout, retry, protocols))
        t.daemon = True
        t.start()
    
    def stop_scan(self):
        self.is_scanning = False
        self.update_status("Scan stopped by user")
        self.reset_buttons()
    
    def reset_buttons(self):
        self.btn_scan.config(state=tk.NORMAL)
        self.btn_stop.config(state=tk.DISABLED)


# ============================================================================
# STANDALONE TEST
# ============================================================================
if __name__ == "__main__":
    root = tk.Tk()
    root.title("Nuclei Scanner - MODULAR WAF EDITION")
    root.geometry("1500x900")
    root.configure(bg="#000000")
    
    scanner = NucleiScanner(root)
    
    root.mainloop()