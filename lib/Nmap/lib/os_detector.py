"""
OS Detector - Professional Grade OS Detection
Detects operating system based on TTL, service banners, and HTTP headers
"""

import re
import socket


class OSDetector:
    """Professional OS Detection Engine"""
    
    def __init__(self, timeout=2.0):
        self.timeout = timeout
    
    def detect(self, ip, port, banner="", service=""):
        """
        Detect OS based on multiple methods
        Returns dict with OS information
        """
        os_info = {
            'family': 'Unknown',
            'version': 'Unknown',
            'confidence': 'Low',
            'details': [],
            'raw_ttl': None
        }
        
        # Method 1: TTL-based detection
        ttl = self._get_ttl(ip, port)
        if ttl:
            os_info['raw_ttl'] = ttl
            ttl_result = self._analyze_ttl(ttl)
            os_info.update(ttl_result)
        
        # Method 2: Service-specific detection
        if port == 22 and banner:  # SSH
            ssh_result = self._detect_from_ssh(banner)
            if ssh_result['family'] != 'Unknown':
                os_info.update(ssh_result)
        
        # Method 3: HTTP headers
        if port in [80, 443, 8080, 8443]:
            http_result = self._detect_from_http(ip, port, banner)
            if http_result['family'] != 'Unknown':
                # Merge without overwriting high-confidence results
                if os_info['confidence'] != 'High':
                    os_info.update(http_result)
        
        return os_info
    
    def format_output(self, os_info):
        """Format OS info for display"""
        if os_info['family'] == 'Unknown':
            return "OS Detection: Unknown (insufficient data)"
        
        output = f"""
OS Family: {os_info['family']}
OS Version: {os_info['version']}
Confidence: {os_info['confidence']}
"""
        
        if os_info.get('raw_ttl'):
            output += f"TTL: {os_info['raw_ttl']}\n"
        
        if os_info.get('details'):
            output += "\nDetection Details:\n"
            for detail in os_info['details']:
                output += f"  • {detail}\n"
        
        return output.strip()
    
    def _get_ttl(self, ip, port):
        """Get TTL from TCP connection"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect((ip, port))
            
            ttl = None
            try:
                ttl = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
            except:
                pass
            
            s.close()
            return ttl
        except:
            return None
    
    def _analyze_ttl(self, ttl):
        """Analyze TTL to determine OS"""
        result = {
            'family': 'Unknown',
            'version': 'Unknown',
            'confidence': 'Medium',
            'details': []
        }
        
        if ttl <= 64:
            result['family'] = 'Linux/Unix'
            result['details'].append(f"TTL: {ttl} (typical for Linux/Unix)")
            
            if ttl == 64:
                result['version'] = 'Linux 2.4/2.6/3.x/4.x/5.x'
                result['confidence'] = 'High'
            elif ttl == 60:
                result['version'] = 'Linux (custom TTL)'
            elif ttl == 63:
                result['version'] = 'OpenBSD/FreeBSD'
                result['details'].append("Likely BSD-based system")
        
        elif ttl <= 128:
            result['family'] = 'Windows'
            result['confidence'] = 'High'
            result['details'].append(f"TTL: {ttl} (typical for Windows)")
            
            if ttl == 128:
                result['version'] = 'Windows 10/11/Server 2016+'
            elif ttl == 127:
                result['version'] = 'Windows 7/8/Server 2008-2012'
        
        elif ttl <= 255:
            result['family'] = 'Network Equipment'
            result['details'].append(f"TTL: {ttl} (typical for routers/switches)")
            result['version'] = 'Cisco IOS/Juniper JunOS/Other Network OS'
        
        return result
    
    def _detect_from_ssh(self, banner):
        """Detect OS from SSH banner"""
        result = {
            'family': 'Unknown',
            'version': 'Unknown',
            'confidence': 'Low',
            'details': []
        }
        
        if not banner:
            return result
        
        result['details'].append(f"SSH Banner: {banner.strip()}")
        
        # Ubuntu
        if 'Ubuntu' in banner:
            result['family'] = 'Linux'
            result['version'] = 'Ubuntu Linux'
            result['confidence'] = 'High'
            
            # Try to extract version
            match = re.search(r'Ubuntu[\s_-]+(\d+\.?\d*)', banner)
            if match:
                result['version'] = f"Ubuntu {match.group(1)}"
        
        # Red Hat / CentOS
        elif 'Red Hat' in banner or 'CentOS' in banner:
            result['family'] = 'Linux'
            result['version'] = 'RHEL/CentOS'
            result['confidence'] = 'High'
            
            if 'CentOS' in banner:
                result['version'] = 'CentOS'
            elif 'Red Hat' in banner:
                result['version'] = 'Red Hat Enterprise Linux'
        
        # Debian
        elif 'Debian' in banner:
            result['family'] = 'Linux'
            result['version'] = 'Debian Linux'
            result['confidence'] = 'High'
        
        # OpenSSH generic
        elif 'OpenSSH' in banner:
            result['family'] = 'Linux/Unix'
            result['version'] = 'Linux (OpenSSH detected)'
            result['confidence'] = 'Medium'
        
        return result
    
    def _detect_from_http(self, ip, port, banner=""):
        """Detect OS from HTTP headers"""
        result = {
            'family': 'Unknown',
            'version': 'Unknown',
            'confidence': 'Low',
            'details': []
        }
        
        # If we already have banner, parse it
        if banner:
            return self._parse_http_banner(banner)
        
        # Otherwise, make HTTP request
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect((ip, port))
            
            request = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
            s.sendall(request.encode())
            
            response = b""
            while True:
                try:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    response += chunk
                except:
                    break
            
            s.close()
            
            response_text = response.decode('utf-8', errors='ignore')
            return self._parse_http_banner(response_text)
        
        except:
            return result
    
    def _parse_http_banner(self, response):
        """Parse HTTP response for OS hints"""
        result = {
            'family': 'Unknown',
            'version': 'Unknown',
            'confidence': 'Low',
            'details': []
        }
        
        # Check for ASP.NET (Windows)
        if 'ASP.NET' in response or 'X-AspNet-Version' in response:
            result['family'] = 'Windows'
            result['version'] = 'Windows Server (IIS/ASP.NET)'
            result['confidence'] = 'High'
            result['details'].append("ASP.NET detected (Windows)")
        
        # Check for PHP (usually Linux)
        elif 'X-Powered-By: PHP' in response:
            result['details'].append("PHP detected (likely Linux)")
            result['confidence'] = 'Medium'
        
        # Check Server header
        if 'Server:' in response:
            for line in response.split('\r\n'):
                if line.startswith('Server:'):
                    server = line.split(':', 1)[1].strip()
                    result['details'].append(f"Server: {server}")
                    
                    if 'Microsoft-IIS' in server:
                        result['family'] = 'Windows'
                        result['version'] = f"Windows Server (IIS {server.split('/')[-1]})"
                        result['confidence'] = 'High'
                    elif 'Apache' in server and 'Win' in server:
                        result['family'] = 'Windows'
                        result['version'] = 'Windows (Apache)'
                        result['confidence'] = 'Medium'
                    elif 'Apache' in server:
                        result['family'] = 'Linux/Unix'
                        result['version'] = 'Linux (Apache)'
                        result['confidence'] = 'Medium'
        
        return result


# Singleton instance for easy import
os_detector = OSDetector()


def detect_os(ip, port, banner="", service=""):
    """Convenience function for OS detection"""
    return os_detector.detect(ip, port, banner, service)


def format_os_output(os_info):
    """Format OS info for display"""
    return os_detector.format_output(os_info)