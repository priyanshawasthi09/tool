"""
Unified Normalized Vulnerability Schema
"""
from typing import Optional, List, Dict, Any
from datetime import datetime
from pydantic import BaseModel, Field


class UnifiedVulnerability(BaseModel):
    """Normalized vulnerability schema for all scanner outputs"""
    
    # Core Identification
    cve_id: Optional[str] = Field(None, description="CVE identifier")
    title: str = Field(..., description="Vulnerability title")
    description: str = Field(..., description="Detailed description")
    
    # Severity & Scoring
    cvss_score: Optional[float] = Field(None, ge=0.0, le=10.0)
    cvss_vector: Optional[str] = None
    severity: str = Field(..., description="CRITICAL, HIGH, MEDIUM, LOW, INFO")
    epss_score: Optional[float] = Field(None, ge=0.0, le=1.0)
    kev_status: bool = Field(False, description="In CISA KEV catalog")
    
    # Source & Asset Information
    tool_source: List[str] = Field(default_factory=list, description="Scanner(s) that found this")
    affected_asset: str = Field(..., description="IP, hostname, or container")
    affected_component: str = Field(..., description="Package, service, or application")
    affected_version: Optional[str] = None
    
    # Attack Details
    attack_vector: Optional[str] = Field(None, description="NETWORK, ADJACENT, LOCAL, PHYSICAL")
    attack_complexity: Optional[str] = None
    privileges_required: Optional[str] = None
    user_interaction: Optional[str] = None
    
    # Evidence
    evidence: Dict[str, Any] = Field(default_factory=dict, description="Raw evidence from scanners")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    
    # Exploit Intelligence
    exploit_available: bool = False
    exploit_maturity: Optional[str] = None  # UNPROVEN, POC, FUNCTIONAL, HIGH
    metasploit_module: Optional[str] = None
    exploitdb_reference: Optional[str] = None
    exploit_urls: List[str] = Field(default_factory=list)
    
    # Weakness & Configuration
    cwe_id: Optional[str] = None
    cwe_name: Optional[str] = None
    cpe_match: List[str] = Field(default_factory=list)
    
    # Enrichment Metadata
    nvd_published_date: Optional[datetime] = None
    nvd_last_modified: Optional[datetime] = None
    references: List[str] = Field(default_factory=list)
    
    # Risk Calculation
    risk_score: Optional[float] = Field(None, description="Calculated priority score")
    asset_importance: str = Field("MEDIUM", description="CRITICAL, HIGH, MEDIUM, LOW")
    
    # Attack Path Context
    attack_path_position: Optional[str] = None  # INITIAL_ACCESS, PRIVILEGE_ESCALATION, etc.
    mitre_techniques: List[str] = Field(default_factory=list)
    
    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class AttackPath(BaseModel):
    """Single or chained attack path"""
    
    path_id: str
    path_type: str = Field(..., description="SINGLE or CHAINED")
    vulnerabilities: List[str] = Field(..., description="CVE IDs involved")
    
    # Attack Flow
    steps: List[Dict[str, Any]] = Field(default_factory=list)
    initial_access: Optional[str] = None
    privilege_escalation: Optional[str] = None
    lateral_movement: Optional[str] = None
    impact: Optional[str] = None
    
    # MITRE ATT&CK Mapping
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    
    # AI-Generated Analysis
    narrative: str = Field(..., description="LLM-generated attack scenario")
    prerequisites: List[str] = Field(default_factory=list)
    likelihood: str = Field(..., description="HIGH, MEDIUM, LOW")
    business_impact: str = Field(..., description="Impact assessment")
    
    # Remediation
    remediation_priority: int = Field(..., ge=1, le=10)
    remediation_steps: List[str] = Field(default_factory=list)


class ConsolidatedReport(BaseModel):
    """Final intelligence-enriched report"""
    
    # Metadata
    report_id: str
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    scan_period: Dict[str, datetime]
    
    # Executive Summary
    total_vulnerabilities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    
    systems_scanned: List[str]
    scanners_used: List[str]
    
    # Findings
    vulnerabilities: List[UnifiedVulnerability]
    
    # Attack Intelligence
    attack_paths: List[AttackPath]
    top_critical_items: List[UnifiedVulnerability]
    
    # Analytics
    most_common_cwe: List[Dict[str, Any]]
    exploit_availability_stats: Dict[str, int]
    kev_vulnerabilities: List[str]
    
    # Recommendations
    executive_summary: str
    analyst_narrative: str
    remediation_roadmap: List[Dict[str, Any]]
    
    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }
