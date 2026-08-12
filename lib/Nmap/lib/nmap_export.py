"""
Nmap Export - Export scan results in multiple formats
"""

import json
import xml.etree.ElementTree as ET
from datetime import datetime


class NmapExporter:
    """Export scan results in various formats"""
    
    @staticmethod
    def export(file_path, results, scan_stats, target):
        """Export results based on file extension"""
        if file_path.endswith('.xml'):
            NmapExporter._export_xml(file_path, results, scan_stats, target)
        elif file_path.endswith('.json'):
            NmapExporter._export_json(file_path, results, scan_stats, target)
        elif file_path.endswith('.html'):
            NmapExporter._export_html(file_path, results, scan_stats, target)
        else:
            NmapExporter._export_txt(file_path, results, scan_stats, target)
    
    @staticmethod
    def _export_xml(file_path, results, scan_stats, target):
        """Export in Nmap XML format"""
        root = ET.Element("nmaprun")
        root.set("scanner", "ultra-nmap")
        root.set("args", "python ultra-nmap.py")
        root.set("start", str(int(datetime.now().timestamp())))
        root.set("version", "1.0")
        
        scaninfo = ET.SubElement(root, "scaninfo")
        scaninfo.set("type", "syn")
        scaninfo.set("protocol", "tcp")
        
        host = ET.SubElement(root, "host")
        host.set("starttime", str(int(datetime.now().timestamp())))
        host.set("endtime", str(int(datetime.now().timestamp())))
        
        address = ET.SubElement(host, "address")
        address.set("addr", target)
        address.set("addrtype", "ipv4")
        
        ports_elem = ET.SubElement(host, "ports")
        
        for result in results:
            port_elem = ET.SubElement(ports_elem, "port")
            port_elem.set("protocol", result.get('protocol', 'tcp'))
            port_elem.set("portid", str(result.get('port', 0)))
            
            state = ET.SubElement(port_elem, "state")
            state.set("state", result.get('status', 'closed').lower().split('|')[0])
            
            service = ET.SubElement(port_elem, "service")
            service.set("name", result.get('service', 'unknown'))
            if result.get('version'):
                service.set("version", result.get('version', ''))
            if result.get('banner'):
                service.set("extrainfo", result.get('banner', '')[:100])
        
        tree = ET.ElementTree(root)
        ET.indent(tree, space="  ")
        tree.write(file_path, encoding="utf-8", xml_declaration=True)
    
    @staticmethod
    def _export_json(file_path, results, scan_stats, target):
        """Export in JSON format"""
        export_data = {
            'scan_info': {
                'target': target,
                'start_time': datetime.now().isoformat(),
                'total_ports': scan_stats['total_ports'],
                'open_ports': scan_stats['open_ports'],
                'duration': scan_stats.get('elapsed', 0),
            },
            'results': results
        }
        
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(export_data, f, indent=2, default=str)
    
    @staticmethod
    def _export_html(file_path, results, scan_stats, target):
        """Export in HTML format with professional styling"""
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Nmap Scan Report - {target}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #1e1e1e; color: #00ff00; }}
        h1 {{ color: #00ff00; border-bottom: 2px solid #00ff00; }}
        table {{ border-collapse: collapse; width: 100%; margin-top: 20px; }}
        th, td {{ border: 1px solid #333; padding: 10px; text-align: left; }}
        th {{ background: #2d2d2d; color: #00ff00; }}
        tr:nth-child(even) {{ background: #252525; }}
        .open {{ color: #00ff00; }}
        .filtered {{ color: #ffff00; }}
        .closed {{ color: #888888; }}
        .vuln {{ color: #ff0000; font-weight: bold; }}
        .stats {{ background: #2d2d2d; padding: 15px; margin: 20px 0; border-radius: 5px; }}
    </style>
</head>
<body>
    <h1>🔍 Nmap Scan Report</h1>
    
    <div class="stats">
        <h2>Scan Information</h2>
        <p><strong>Target:</strong> {target}</p>
        <p><strong>Scan Time:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p><strong>Total Ports:</strong> {scan_stats['total_ports']}</p>
        <p><strong>Open Ports:</strong> {scan_stats['open_ports']}</p>
        <p><strong>Duration:</strong> {scan_stats.get('elapsed', 0):.1f} seconds</p>
    </div>
    
    <h2>Open Ports</h2>
    <table>
        <tr>
            <th>Port</th>
            <th>Protocol</th>
            <th>Status</th>
            <th>Service</th>
            <th>Version</th>
            <th>Banner</th>
        </tr>
"""
        
        for result in results:
            status_class = result.get('status', 'closed').lower().split('|')[0]
            if result.get('vulns'):
                status_class = 'vuln'
            
            html += f"""        <tr class="{status_class}">
            <td>{result.get('port', 'N/A')}</td>
            <td>{result.get('protocol', 'tcp').upper()}</td>
            <td>{result.get('status', 'N/A')}</td>
            <td>{result.get('service', 'Unknown')}</td>
            <td>{result.get('version', '')}</td>
            <td>{result.get('banner', 'N/A')[:100]}</td>
        </tr>
"""
        
        html += """    </table>
</body>
</html>
"""
        
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(html)
    
    @staticmethod
    def _export_txt(file_path, results, scan_stats, target):
        """Export in text format"""
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write("="*80 + "\n")
            f.write("      NMAP-STYLE PORT SCAN REPORT - ULTRA POWERFUL EDITION\n")
            f.write("="*80 + "\n\n")
            f.write(f"Target: {target}\n")
            f.write(f"Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Total Ports Scanned: {scan_stats['total_ports']}\n")
            f.write(f"Open Ports Found: {scan_stats['open_ports']}\n")
            f.write(f"Duration: {scan_stats.get('elapsed', 0):.1f} seconds\n")
            f.write("="*80 + "\n\n")
            
            for i, result in enumerate(results, 1):
                f.write(f"[{i}] PORT {result.get('port')}/{result.get('protocol', 'tcp').lower()}\n")
                f.write(f"    Status:  {result.get('status')}\n")
                f.write(f"    Service: {result.get('service')}\n")
                f.write(f"    Version: {result.get('version', 'N/A')}\n")
                
                if result.get('banner'):
                    f.write(f"    Banner:\n")
                    for line in result['banner'].split('\n'):
                        f.write(f"        {line}\n")
                
                if result.get('ssl_info'):
                    f.write(f"    SSL/TLS Info:\n")
                    for line in result['ssl_info'].split('\n'):
                        f.write(f"        {line}\n")
                
                if result.get('http_info'):
                    f.write(f"    HTTP Info:\n")
                    for line in result['http_info'].split('\n'):
                        f.write(f"        {line}\n")
                
                if result.get('os_info'):
                    f.write(f"    OS Info: {result.get('os_info')}\n")
                
                if result.get('vulns'):
                    f.write(f"    ⚠️  VULNERABILITIES:\n")
                    for vuln in result['vulns']:
                        f.write(f"        🔴 {vuln.get('name')}\n")
                        f.write(f"           Severity: {vuln.get('severity')}\n")
                        f.write(f"           CVE: {vuln.get('cve', 'N/A')}\n")
                
                f.write("-"*80 + "\n")