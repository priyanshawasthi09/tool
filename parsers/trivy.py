"""
Trivy JSON Parser
"""
from typing import List, Dict, Any
from datetime import datetime
from .base import BaseParser
from schema import UnifiedVulnerability


class TrivyParser(BaseParser):
    """Parse Trivy container/filesystem scan results"""
    
    def __init__(self):
        super().__init__("Trivy")
    
    def parse(self, raw_data: Dict[str, Any]) -> List[UnifiedVulnerability]:
        """Parse Trivy JSON output"""
        vulnerabilities = []
        
        # Trivy structure: Results -> Vulnerabilities
        results = raw_data.get('Results', [])
        
        for result in results:
            target = result.get('Target', 'unknown')
            vulns = result.get('Vulnerabilities', [])
            
            for vuln in vulns:
                try:
                    unified = self._parse_trivy_vuln(vuln, target)
                    vulnerabilities.append(unified)
                except Exception as e:
                    print(f"Error parsing Trivy vuln: {e}")
                    continue
        
        return vulnerabilities
    
    def _parse_trivy_vuln(self, vuln: Dict, target: str) -> UnifiedVulnerability:
        """Convert single Trivy vulnerability to unified schema"""
        
        cve_id = vuln.get('VulnerabilityID')
        pkg_name = vuln.get('PkgName', 'unknown')
        installed_version = vuln.get('InstalledVersion', '')
        
        # CVSS scoring
        cvss_score = None
        cvss_vector = None
        
        if 'CVSS' in vuln:
            cvss_data = vuln['CVSS']
            # Try v3 first, then v2
            if 'nvd' in cvss_data:
                cvss_score = cvss_data['nvd'].get('V3Score') or cvss_data['nvd'].get('V2Score')
                cvss_vector = cvss_data['nvd'].get('V3Vector') or cvss_data['nvd'].get('V2Vector')
        
        severity = self._normalize_severity(vuln.get('Severity', 'MEDIUM'))
        
        return UnifiedVulnerability(
            cve_id=cve_id,
            title=vuln.get('Title', f"{cve_id} in {pkg_name}"),
            description=vuln.get('Description', ''),
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            severity=severity,
            tool_source=[self.scanner_name],
            affected_asset=target,
            affected_component=pkg_name,
            affected_version=installed_version,
            evidence={
                'fixed_version': vuln.get('FixedVersion'),
                'primary_url': vuln.get('PrimaryURL'),
                'data_source': vuln.get('DataSource', {})
            },
            references=vuln.get('References', []),
            cwe_id=vuln.get('CweIDs', [None])[0] if vuln.get('CweIDs') else None,
            nvd_published_date=self._parse_date(vuln.get('PublishedDate')),
            nvd_last_modified=self._parse_date(vuln.get('LastModifiedDate'))
        )
    
    def _parse_date(self, date_str: str) -> datetime:
        """Parse ISO date string"""
        if not date_str:
            return None
        try:
            return datetime.fromisoformat(date_str.replace('Z', '+00:00'))
        except:
            return None
