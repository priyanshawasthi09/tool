"""
Base Parser Interface
"""
from abc import ABC, abstractmethod
from typing import List, Dict, Any
from schema import UnifiedVulnerability


class BaseParser(ABC):
    """Abstract base class for all scanner parsers"""
    
    def __init__(self, scanner_name: str):
        self.scanner_name = scanner_name
    
    @abstractmethod
    def parse(self, raw_data: Any) -> List[UnifiedVulnerability]:
        """
        Parse raw scanner output into unified schema
        
        Args:
            raw_data: Raw scanner output (dict, XML, etc.)
            
        Returns:
            List of UnifiedVulnerability objects
        """
        pass
    
    def _normalize_severity(self, severity: str) -> str:
        """Normalize severity levels across scanners"""
        severity_upper = severity.upper()
        
        severity_map = {
            'CRITICAL': 'CRITICAL',
            'HIGH': 'HIGH',
            'MEDIUM': 'MEDIUM',
            'MODERATE': 'MEDIUM',
            'LOW': 'LOW',
            'INFO': 'INFO',
            'INFORMATIONAL': 'INFO',
            'NONE': 'INFO',
        }
        
        return severity_map.get(severity_upper, 'MEDIUM')
    
    def _extract_cve(self, text: str) -> str:
        """Extract CVE ID from text"""
        import re
        match = re.search(r'CVE-\d{4}-\d{4,}', text, re.IGNORECASE)
        return match.group(0).upper() if match else None
    
    def _cvss_to_severity(self, cvss_score: float) -> str:
        """Convert CVSS score to severity level"""
        if cvss_score >= 9.0:
            return 'CRITICAL'
        elif cvss_score >= 7.0:
            return 'HIGH'
        elif cvss_score >= 4.0:
            return 'MEDIUM'
        elif cvss_score > 0.0:
            return 'LOW'
        else:
            return 'INFO'
