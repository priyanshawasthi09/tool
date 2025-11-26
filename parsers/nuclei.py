"""
Nuclei JSON Parser
"""
from typing import List, Dict, Any
from .base import BaseParser
from schema import UnifiedVulnerability


class NucleiParser(BaseParser):
    """Parse Nuclei scan results"""
    
    def __init__(self):
        super().__init__("Nuclei")
    
    def parse(self, raw_data: Any) -> List[UnifiedVulnerability]:
        """Parse Nuclei JSONL output"""
        vulnerabilities = []
        
        # Nuclei outputs JSONL (one JSON per line)
        if isinstance(raw_data, str):
            lines = raw_data.strip().split('\n')
            for line in lines:
                if line.strip():
                    import json
                    try:
                        finding = json.loads(line)
                        vuln = self._parse_nuclei_finding(finding)
                        if vuln:
                            vulnerabilities.append(vuln)
                    except json.JSONDecodeError:
                        continue
        elif isinstance(raw_data, list):
            # Already parsed as list
            for finding in raw_data:
                vuln = self._parse_nuclei_finding(finding)
                if vuln:
                    vulnerabilities.append(vuln)
        elif isinstance(raw_data, dict):
            # Single finding
            vuln = self._parse_nuclei_finding(raw_data)
            if vuln:
                vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def _parse_nuclei_finding(self, finding: Dict) -> UnifiedVulnerability:
        """Convert Nuclei finding to unified schema"""
        
        info = finding.get('info', {})
        template_id = finding.get('template-id', finding.get('templateID', 'unknown'))
        
        # Extract CVE if present
        cve_id = None
        classification = info.get('classification', {})
        cve_ids = classification.get('cve-id', [])
        if cve_ids:
            if isinstance(cve_ids, list):
                cve_id = cve_ids[0]
            else:
                cve_id = cve_ids
        
        # Severity mapping
        severity_map = {
            'critical': 'CRITICAL',
            'high': 'HIGH',
            'medium': 'MEDIUM',
            'low': 'LOW',
            'info': 'INFO',
            'informational': 'INFO'
        }
        severity = severity_map.get(info.get('severity', 'medium').lower(), 'MEDIUM')
        
        # CVSS if available
        cvss_score = None
        cvss_metrics = classification.get('cvss-metrics')
        if cvss_metrics:
            # Try to extract score from metrics string
            import re
            score_match = re.search(r'CVSS:3\.\d/AV:[NALP]/.*', cvss_metrics)
            if score_match:
                # Would need full CVSS calculator, use severity as proxy
                pass
        
        # Extract matched URL/host
        matched = finding.get('matched-at', finding.get('host', 'unknown'))
        
        return UnifiedVulnerability(
            cve_id=cve_id,
            title=info.get('name', template_id),
            description=info.get('description', ''),
            cvss_score=cvss_score,
            severity=severity,
            tool_source=[self.scanner_name],
            affected_asset=matched,
            affected_component=template_id,
            evidence={
                'template_id': template_id,
                'matcher_name': finding.get('matcher-name'),
                'extracted_results': finding.get('extracted-results', []),
                'curl_command': finding.get('curl-command')
            },
            references=info.get('reference', []) if isinstance(info.get('reference'), list) else [info.get('reference')] if info.get('reference') else [],
            cwe_id=classification.get('cwe-id', [None])[0] if classification.get('cwe-id') else None,
            attack_vector='NETWORK'  # Nuclei is web-focused
        )
