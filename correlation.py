"""
Vulnerability Correlation and Deduplication Engine
"""
from typing import List, Dict
from collections import defaultdict
from schema import UnifiedVulnerability


class VulnerabilityCorrelator:
    """Correlate and deduplicate vulnerabilities from multiple scanners"""
    
    def __init__(self):
        self.merge_strategies = {
            'cvss_score': self._merge_max,
            'severity': self._merge_highest_severity,
            'tool_source': self._merge_list,
            'evidence': self._merge_dict,
            'references': self._merge_list,
            'exploit_available': self._merge_or,
            'kev_status': self._merge_or,
        }
    
    def correlate(self, vulnerabilities: List[UnifiedVulnerability]) -> List[UnifiedVulnerability]:
        """
        Correlate and deduplicate vulnerabilities
        
        Groups by:
        1. CVE ID + Affected Asset (same CVE on same system)
        2. Title + Affected Asset (for non-CVE findings)
        """
        
        # Group vulnerabilities
        cve_groups = defaultdict(list)
        non_cve_groups = defaultdict(list)
        
        for vuln in vulnerabilities:
            if vuln.cve_id:
                key = (vuln.cve_id, vuln.affected_asset)
                cve_groups[key].append(vuln)
            else:
                # For non-CVE findings, group by title + asset
                key = (vuln.title.lower().strip(), vuln.affected_asset)
                non_cve_groups[key].append(vuln)
        
        # Merge duplicates
        merged_vulnerabilities = []
        
        for key, vuln_list in cve_groups.items():
            merged = self._merge_vulnerabilities(vuln_list)
            merged_vulnerabilities.append(merged)
        
        for key, vuln_list in non_cve_groups.items():
            if len(vuln_list) > 1:
                # Only merge if multiple scanners found the same issue
                merged = self._merge_vulnerabilities(vuln_list)
                merged_vulnerabilities.append(merged)
            else:
                merged_vulnerabilities.append(vuln_list[0])
        
        return merged_vulnerabilities
    
    def _merge_vulnerabilities(self, vuln_list: List[UnifiedVulnerability]) -> UnifiedVulnerability:
        """Merge multiple vulnerability reports into one"""
        
        if len(vuln_list) == 1:
            return vuln_list[0]
        
        # Start with the first vulnerability as base
        merged = vuln_list[0].model_copy(deep=True)
        
        # Merge tool sources
        all_sources = set()
        for vuln in vuln_list:
            all_sources.update(vuln.tool_source)
        merged.tool_source = sorted(list(all_sources))
        
        # Merge CVSS scores (take highest)
        cvss_scores = [v.cvss_score for v in vuln_list if v.cvss_score]
        if cvss_scores:
            merged.cvss_score = max(cvss_scores)
        
        # Merge severity (take highest)
        severities = [v.severity for v in vuln_list]
        merged.severity = self._get_highest_severity(severities)
        
        # Merge EPSS (take highest)
        epss_scores = [v.epss_score for v in vuln_list if v.epss_score]
        if epss_scores:
            merged.epss_score = max(epss_scores)
        
        # Merge KEV status (OR logic)
        merged.kev_status = any(v.kev_status for v in vuln_list)
        
        # Merge exploit availability (OR logic)
        merged.exploit_available = any(v.exploit_available for v in vuln_list)
        
        # Merge evidence from all sources
        merged_evidence = {}
        for vuln in vuln_list:
            for source in vuln.tool_source:
                merged_evidence[source] = vuln.evidence
        merged.evidence = merged_evidence
        
        # Merge references
        all_refs = set()
        for vuln in vuln_list:
            all_refs.update(vuln.references)
        merged.references = sorted(list(all_refs))
        
        # Merge descriptions (take longest)
        descriptions = [v.description for v in vuln_list if v.description]
        if descriptions:
            merged.description = max(descriptions, key=len)
        
        # Merge CWE (prefer non-None)
        for vuln in vuln_list:
            if vuln.cwe_id and not merged.cwe_id:
                merged.cwe_id = vuln.cwe_id
                merged.cwe_name = vuln.cwe_name
                break
        
        # Merge exploit metadata
        for vuln in vuln_list:
            if vuln.metasploit_module and not merged.metasploit_module:
                merged.metasploit_module = vuln.metasploit_module
            if vuln.exploitdb_reference and not merged.exploitdb_reference:
                merged.exploitdb_reference = vuln.exploitdb_reference
            if vuln.exploit_urls:
                merged.exploit_urls.extend(vuln.exploit_urls)
        
        merged.exploit_urls = list(set(merged.exploit_urls))
        
        return merged
    
    def _get_highest_severity(self, severities: List[str]) -> str:
        """Return the highest severity level"""
        severity_order = {
            'CRITICAL': 5,
            'HIGH': 4,
            'MEDIUM': 3,
            'LOW': 2,
            'INFO': 1
        }
        
        highest = max(severities, key=lambda s: severity_order.get(s, 0))
        return highest
    
    def _merge_max(self, values: List) -> float:
        """Merge strategy: take maximum value"""
        return max(v for v in values if v is not None)
    
    def _merge_highest_severity(self, values: List[str]) -> str:
        """Merge strategy: take highest severity"""
        return self._get_highest_severity(values)
    
    def _merge_list(self, values: List[List]) -> List:
        """Merge strategy: combine and deduplicate lists"""
        combined = set()
        for v in values:
            if v:
                combined.update(v)
        return sorted(list(combined))
    
    def _merge_dict(self, values: List[Dict]) -> Dict:
        """Merge strategy: combine dictionaries"""
        merged = {}
        for v in values:
            if v:
                merged.update(v)
        return merged
    
    def _merge_or(self, values: List[bool]) -> bool:
        """Merge strategy: OR logic"""
        return any(values)
    
    def calculate_risk_scores(self, vulnerabilities: List[UnifiedVulnerability], 
                             config: Dict) -> List[UnifiedVulnerability]:
        """Calculate risk priority scores for vulnerabilities"""
        
        weights = config.get('risk_scoring', {})
        
        for vuln in vulnerabilities:
            score = 0.0
            
            # CVSS component
            if vuln.cvss_score:
                cvss_normalized = vuln.cvss_score / 10.0
                score += cvss_normalized * weights.get('cvss_weight', 0.30)
            
            # EPSS component
            if vuln.epss_score:
                score += vuln.epss_score * weights.get('epss_weight', 0.25)
            
            # KEV component
            if vuln.kev_status:
                score += 1.0 * weights.get('kev_weight', 0.20)
            
            # Exploit availability component
            if vuln.exploit_available:
                score += 1.0 * weights.get('exploit_available_weight', 0.15)
            
            # Asset importance component
            asset_importance_map = {
                'CRITICAL': 1.0,
                'HIGH': 0.75,
                'MEDIUM': 0.5,
                'LOW': 0.25
            }
            asset_score = asset_importance_map.get(vuln.asset_importance, 0.5)
            score += asset_score * weights.get('asset_importance_weight', 0.10)
            
            # Normalize to 0-10 scale
            vuln.risk_score = round(score * 10, 2)
        
        return vulnerabilities
