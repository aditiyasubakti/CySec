"""
Vulnerability Scanner - Professional Grade
Checks for common vulnerabilities based on service, version, and banner
"""

import re


class VulnScanner:
    """Professional Vulnerability Scanner"""
    
    def __init__(self):
        # Vulnerability database
        self.vuln_db = self._build_vuln_db()
    
    def scan(self, ip, port, service, version, banner):
        """
        Scan for vulnerabilities
        Returns list of vulnerability dicts
        """
        vulns = []
        
        # Check each vulnerability category
        vulns.extend(self._check_critical(ip, port, service, version, banner))
        vulns.extend(self._check_high(ip, port, service, version, banner))
        vulns.extend(self._check_medium(ip, port, service, version, banner))
        vulns.extend(self._check_low(ip, port, service, version, banner))
        
        # Sort by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        vulns.sort(key=lambda x: severity_order.get(x['severity'], 4))
        
        return vulns
    
    def format_vulns(self, vulns):
        """Format vulnerabilities for display"""
        if not vulns:
            return "✅ No vulnerabilities detected"
        
        output = f"\n⚠️  VULNERABILITIES DETECTED: {len(vulns)}\n"
        output += "=" * 80 + "\n"
        
        for i, vuln in enumerate(vulns, 1):
            severity_emoji = {
                'CRITICAL': '🔴',
                'HIGH': '🟠',
                'MEDIUM': '🟡',
                'LOW': ''
            }.get(vuln['severity'], '⚪')
            
            output += f"\n{severity_emoji} [{i}] {vuln['name']}\n"
            output += f"   Severity: {vuln['severity']}\n"
            output += f"   CVSS: {vuln.get('cvss', 'N/A')}\n"
            output += f"   Description: {vuln['description']}\n"
            
            if vuln.get('cve') and vuln['cve'] != 'N/A':
                output += f"   CVE: {vuln['cve']}\n"
            
            if vuln.get('remediation'):
                output += f"   Remediation: {vuln['remediation']}\n"
            
            output += "-" * 80 + "\n"
        
        return output
    
    def _build_vuln_db(self):
        """Build vulnerability database"""
        return {
            'eternalblue': {
                'name': 'SMBv1 Enabled (EternalBlue)',
                'severity': 'CRITICAL',
                'cve': 'CVE-2017-0144',
                'cvss': '10.0',
                'description': 'SMBv1 protocol is enabled. Vulnerable to EternalBlue exploit.',
                'remediation': 'Disable SMBv1 and enable SMBv2/v3. Apply MS17-010 patch.'
            },
            'heartbleed': {
                'name': 'OpenSSL Heartbleed',
                'severity': 'CRITICAL',
                'cve': 'CVE-2014-0160',
                'cvss': '9.8',
                'description': 'OpenSSL version is vulnerable to Heartbleed attack.',
                'remediation': 'Upgrade OpenSSL to 1.0.1g or later.'
            },
            'shellshock': {
                'name': 'CGI Shellshock Vulnerability',
                'severity': 'CRITICAL',
                'cve': 'CVE-2014-6271',
                'cvss': '10.0',
                'description': 'CGI scripts detected. May be vulnerable to Shellshock.',
                'remediation': 'Update Bash to patched version. Disable CGI if not needed.'
            },
            'redis_noauth': {
                'name': 'Redis Without Authentication',
                'severity': 'CRITICAL',
                'cve': 'N/A',
                'cvss': '9.8',
                'description': 'Redis server is accessible without authentication.',
                'remediation': 'Enable Redis authentication with requirepass. Bind to localhost only.'
            },
            'mongodb_noauth': {
                'name': 'MongoDB Possibly Without Authentication',
                'severity': 'CRITICAL',
                'cve': 'N/A',
                'cvss': '9.8',
                'description': 'MongoDB port is open. May be accessible without authentication.',
                'remediation': 'Enable authentication. Bind to localhost. Use firewall rules.'
            },
            'weak_ssl': {
                'name': 'Weak SSL/TLS Protocol',
                'severity': 'HIGH',
                'cve': 'CVE-2014-3566',
                'cvss': '7.5',
                'description': 'Deprecated SSL/TLS protocols detected (SSLv2/SSLv3/TLSv1.0).',
                'remediation': 'Disable SSLv2, SSLv3, and TLSv1.0. Enable TLSv1.2+ only.'
            },
            'weak_cipher': {
                'name': 'Weak Cipher Suites',
                'severity': 'HIGH',
                'cve': 'N/A',
                'cvss': '6.8',
                'description': 'Weak cipher suites detected (RC4, DES, or MD5).',
                'remediation': 'Disable weak ciphers. Use AES-GCM with SHA256/SHA384.'
            },
            'anonymous_ftp': {
                'name': 'Anonymous FTP Login',
                'severity': 'HIGH',
                'cve': 'N/A',
                'cvss': '7.5',
                'description': 'FTP server allows anonymous login.',
                'remediation': 'Disable anonymous FTP access. Require authentication.'
            },
            'telnet': {
                'name': 'Telnet Service Enabled',
                'severity': 'MEDIUM',
                'cve': 'N/A',
                'cvss': '6.5',
                'description': 'Telnet transmits data in plaintext including passwords.',
                'remediation': 'Disable Telnet. Use SSH instead.'
            },
            'ftp_plain': {
                'name': 'FTP Service Enabled',
                'severity': 'MEDIUM',
                'cve': 'N/A',
                'cvss': '6.5',
                'description': 'FTP transmits credentials in plaintext.',
                'remediation': 'Use SFTP or FTPS instead of plain FTP.'
            },
            'outdated_apache': {
                'name': 'Outdated Apache Version',
                'severity': 'MEDIUM',
                'cve': 'Multiple CVEs',
                'cvss': '5.0',
                'description': 'Apache version is outdated and may have known vulnerabilities.',
                'remediation': 'Upgrade Apache to latest stable version (currently 2.4.x).'
            },
            'outdated_ssh': {
                'name': 'Outdated OpenSSH Version',
                'severity': 'MEDIUM',
                'cve': 'Multiple CVEs',
                'cvss': '5.0',
                'description': 'OpenSSH version is outdated.',
                'remediation': 'Upgrade OpenSSH to latest version.'
            },
            'dangerous_http_methods': {
                'name': 'Dangerous HTTP Methods Enabled',
                'severity': 'MEDIUM',
                'cve': 'N/A',
                'cvss': '5.0',
                'description': 'HTTP methods PUT/DELETE/TRACE may be enabled.',
                'remediation': 'Disable unnecessary HTTP methods. Allow only GET/POST.'
            },
            'missing_headers': {
                'name': 'Missing Security Headers',
                'severity': 'LOW',
                'cve': 'N/A',
                'cvss': '3.0',
                'description': 'Missing HTTP security headers.',
                'remediation': 'Add security headers to HTTP responses.'
            }
        }
    
    def _check_critical(self, ip, port, service, version, banner):
        """Check for CRITICAL vulnerabilities"""
        vulns = []
        banner_lower = banner.lower()
        
        # EternalBlue (SMBv1)
        if port == 445:
            if 'smbv1' in banner_lower or 'smb 1.0' in banner_lower:
                vuln = self.vuln_db['eternalblue'].copy()
                vulns.append(vuln)
        
        # Heartbleed (OpenSSL)
        if port in [443, 8443]:
            if 'openssl' in banner_lower:
                try:
                    version_match = re.search(r'openssl[\s/]+(\d+\.\d+\.\d+)', banner, re.IGNORECASE)
                    if version_match:
                        ver = version_match.group(1)
                        ver_parts = list(map(int, ver.split('.')))
                        if ver_parts < [1, 0, 1]:
                            vuln = self.vuln_db['heartbleed'].copy()
                            vuln['description'] = f"OpenSSL {ver} is vulnerable to Heartbleed (CVE-2014-0160)"
                            vulns.append(vuln)
                except:
                    pass
        
        # Shellshock (CGI)
        if port in [80, 443, 8080]:
            if 'cgi' in banner_lower:
                vuln = self.vuln_db['shellshock'].copy()
                vulns.append(vuln)
        
        # Redis without auth
        if port == 6379:
            if 'redis' in banner_lower:
                vuln = self.vuln_db['redis_noauth'].copy()
                vulns.append(vuln)
        
        # MongoDB without auth
        if port == 27017:
            vuln = self.vuln_db['mongodb_noauth'].copy()
            vulns.append(vuln)
        
        return vulns
    
    def _check_high(self, ip, port, service, version, banner):
        """Check for HIGH vulnerabilities"""
        vulns = []
        banner_lower = banner.lower()
        
        # Weak SSL/TLS
        if port in [443, 8443, 465, 993, 995]:
            if any(proto in banner_lower for proto in ['sslv2', 'sslv3', 'tlsv1.0']):
                vuln = self.vuln_db['weak_ssl'].copy()
                vulns.append(vuln)
        
        # Weak ciphers
        if port in [443, 8443]:
            if any(cipher in banner_lower for cipher in ['rc4', 'des', 'md5']):
                vuln = self.vuln_db['weak_cipher'].copy()
                vulns.append(vuln)
        
        # Anonymous FTP
        if port == 21:
            if 'anonymous' in banner_lower or 'ftp' in banner_lower:
                vuln = self.vuln_db['anonymous_ftp'].copy()
                vulns.append(vuln)
        
        return vulns
    
    def _check_medium(self, ip, port, service, version, banner):
        """Check for MEDIUM vulnerabilities"""
        vulns = []
        banner_lower = banner.lower()
        
        # Outdated Apache
        if service.lower() == 'apache' and version:
            try:
                ver_parts = version.split('.')
                if len(ver_parts) >= 2:
                    major = int(ver_parts[0])
                    minor = int(ver_parts[1])
                    if major < 2 or (major == 2 and minor < 4):
                        vuln = self.vuln_db['outdated_apache'].copy()
                        vuln['description'] = f"Apache {version} is outdated and may have known vulnerabilities"
                        vulns.append(vuln)
            except:
                pass
        
        # Outdated OpenSSH
        if service.lower() == 'openssh' and version:
            try:
                ver_parts = version.split('.')
                if len(ver_parts) >= 2:
                    major = int(ver_parts[0])
                    minor = int(ver_parts[1])
                    if major < 7 or (major == 7 and minor < 9):
                        vuln = self.vuln_db['outdated_ssh'].copy()
                        vuln['description'] = f"OpenSSH {version} is outdated"
                        vulns.append(vuln)
            except:
                pass
        
        # Telnet
        if port == 23:
            vuln = self.vuln_db['telnet'].copy()
            vulns.append(vuln)
        
        # FTP
        if port == 21:
            vuln = self.vuln_db['ftp_plain'].copy()
            vulns.append(vuln)
        
        # Dangerous HTTP methods
        if port in [80, 8080]:
            if 'allow' in banner_lower:
                if any(method in banner.upper() for method in ['PUT', 'DELETE', 'TRACE']):
                    vuln = self.vuln_db['dangerous_http_methods'].copy()
                    vulns.append(vuln)
        
        return vulns
    
    def _check_low(self, ip, port, service, version, banner):
        """Check for LOW vulnerabilities"""
        vulns = []
        banner_lower = banner.lower()
        
        # Missing security headers
        if port in [80, 443, 8080]:
            missing = []
            if 'x-frame-options' not in banner_lower:
                missing.append('X-Frame-Options')
            if 'x-content-type-options' not in banner_lower:
                missing.append('X-Content-Type-Options')
            if 'strict-transport-security' not in banner_lower and port == 443:
                missing.append('Strict-Transport-Security')
            
            if missing:
                vuln = self.vuln_db['missing_headers'].copy()
                vuln['description'] = f"Missing headers: {', '.join(missing)}"
                vulns.append(vuln)
        
        return vulns


# Singleton instance
vuln_scanner = VulnScanner()


def scan_vulnerabilities(ip, port, service, version, banner):
    """Convenience function for vulnerability scanning"""
    return vuln_scanner.scan(ip, port, service, version, banner)


def format_vulnerabilities(vulns):
    """Format vulnerabilities for display"""
    return vuln_scanner.format_vulns(vulns)