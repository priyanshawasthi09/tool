"""
OpenVAS XML/JSON Parser
"""
from typing import List, Dict, Any
import xmltodict
from .base import BaseParser
from schema import UnifiedVulnerability


class OpenVASParser(BaseParser):
    """Parse OpenVAS scan results"""
    
    def __init__(self):
        super().__init__("OpenVAS")
    
    def parse(self, raw_data: Any) -> List[UnifiedVulnerability]:
        """Parse OpenVAS XML or JSON output"""
        
        if isinstance(raw_data, str):
            # XML input
            raw_data = xmltodict.parse(raw_data)
        
        vulnerabilities = []
        
        # OpenVAS structure varies, handle common formats
        report = raw_data.get('report', {})
        results = report.get('results', {}).get('result', [])
        
        # Ensure results is a list
        if isinstance(results, dict):
            results = [results]
        
        for result in results:
            try:
                unified = self._parse_openvas_result(result)
                if unified:
                    vulnerabilities.append(unified)
            except Exception as e:
                print(f"Error parsing OpenVAS result: {e}")
                continue
        
        return vulnerabilities
    
    def _parse_openvas_result(self, result: Dict) -> UnifiedVulnerability:
        """Convert OpenVAS result to unified schema"""
        
        # Extract host information
        host = result.get('host', {})
        if isinstance(host, dict):
            affected_asset = host.get('#text', 'unknown')
        else:
            affected_asset = str(host)
        
        # Extract vulnerability details
        nvt = result.get('nvt', {})
        name = nvt.get('name', result.get('name', 'Unknown'))
        
        # CVE extraction
        cve_id = None
        refs = nvt.get('refs', {}).get('ref', [])
        if isinstance(refs, dict):
            refs = [refs]
        
        for ref in refs:
            if isinstance(ref, dict) and ref.get('@type') == 'cve':
                cve_id = ref.get('@id')
                break
        
        # CVSS score
        cvss_score = None
        cvss_base = nvt.get('cvss_base')
        if cvss_base:
            try:
                cvss_score = float(cvss_base)
            except:
                pass
        
        # Severity
        severity_text = result.get('severity', result.get('threat', 'Medium'))
        severity = self._normalize_severity(severity_text)
        
        # Description
        description = result.get('description', nvt.get('tags', {}).get('summary', ''))
        
        return UnifiedVulnerability(
            cve_id=cve_id,
            title=name,
            description=description,
            cvss_score=cvss_score,
            severity=severity,
            tool_source=[self.scanner_name],
            affected_asset=affected_asset,
            affected_component=result.get('port', 'general'),
            evidence={
                'nvt_oid': nvt.get('@oid'),
                'port': result.get('port'),
                'qod': result.get('qod', {}).get('value')
            }
        )
