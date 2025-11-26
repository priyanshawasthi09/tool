"""
Nmap XML Parser
"""
from typing import List, Dict, Any
import xmltodict
from .base import BaseParser
from schema import UnifiedVulnerability


class NmapParser(BaseParser):
    """Parse Nmap scan results (especially with vuln scripts)"""
    
    def __init__(self):
        super().__init__("Nmap")
    
    def parse(self, raw_data: Any) -> List[UnifiedVulnerability]:
        """Parse Nmap XML output"""
        
        if isinstance(raw_data, str):
            raw_data = xmltodict.parse(raw_data)
        
        vulnerabilities = []
        
        # Nmap structure: nmaprun -> host
        nmaprun = raw_data.get('nmaprun', {})
        hosts = nmaprun.get('host', [])
        
        if isinstance(hosts, dict):
            hosts = [hosts]
        
        for host in hosts:
            host_vulns = self._parse_host(host)
            vulnerabilities.extend(host_vulns)
        
        return vulnerabilities
    
    def _parse_host(self, host: Dict) -> List[UnifiedVulnerability]:
        """Parse vulnerabilities from a single host"""
        vulnerabilities = []
        
        # Get host address
        address = host.get('address', {})
        if isinstance(address, list):
            address = address[0]
        affected_asset = address.get('@addr', 'unknown')
        
        # Parse ports
        ports = host.get('ports', {}).get('port', [])
        if isinstance(ports, dict):
            ports = [ports]
        
        for port in ports:
            port_vulns = self._parse_port(port, affected_asset)
            vulnerabilities.extend(port_vulns)
        
        # Parse host scripts (vuln scripts)
        hostscript = host.get('hostscript', {})
        scripts = hostscript.get('script', [])
        if isinstance(scripts, dict):
            scripts = [scripts]
        
        for script in scripts:
            script_vulns = self._parse_vuln_script(script, affected_asset, 'host')
            vulnerabilities.extend(script_vulns)
        
        return vulnerabilities
    
    def _parse_port(self, port: Dict, affected_asset: str) -> List[UnifiedVulnerability]:
        """Parse vulnerabilities from port scripts"""
        vulnerabilities = []
        
        port_id = port.get('@portid', 'unknown')
        service = port.get('service', {}).get('@name', 'unknown')
        
        scripts = port.get('script', [])
        if isinstance(scripts, dict):
            scripts = [scripts]
        
        for script in scripts:
            script_vulns = self._parse_vuln_script(script, affected_asset, f"{service}/{port_id}")
            vulnerabilities.extend(script_vulns)
        
        return vulnerabilities
    
    def _parse_vuln_script(self, script: Dict, affected_asset: str, component: str) -> List[UnifiedVulnerability]:
        """Parse vulnerability from Nmap NSE script output"""
        vulnerabilities = []
        
        script_id = script.get('@id', '')
        
        # Only process vulnerability-related scripts
        if 'vuln' not in script_id.lower():
            return vulnerabilities
        
        output = script.get('@output', '')
        
        # Try to extract CVEs from output
        import re
        cve_matches = re.findall(r'CVE-\d{4}-\d{4,}', output, re.IGNORECASE)
        
        if cve_matches:
            for cve in cve_matches:
                vuln = UnifiedVulnerability(
                    cve_id=cve.upper(),
                    title=f"Vulnerability detected by {script_id}",
                    description=output[:500],
                    severity='MEDIUM',  # Default, will be enriched
                    tool_source=[self.scanner_name],
                    affected_asset=affected_asset,
                    affected_component=component,
                    evidence={
                        'nse_script': script_id,
                        'full_output': output
                    }
                )
                vulnerabilities.append(vuln)
        else:
            # Generic vulnerability without CVE
            vuln = UnifiedVulnerability(
                cve_id=None,
                title=script_id.replace('-', ' ').title(),
                description=output[:500],
                severity='MEDIUM',
                tool_source=[self.scanner_name],
                affected_asset=affected_asset,
                affected_component=component,
                evidence={
                    'nse_script': script_id,
                    'full_output': output
                }
            )
            vulnerabilities.append(vuln)
        
        return vulnerabilities
