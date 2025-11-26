"""
Consolidated Report Generation
"""
import json
from typing import List, Dict
from datetime import datetime
from collections import Counter
from schema import UnifiedVulnerability, AttackPath, ConsolidatedReport
import uuid


class ReportGenerator:
    """Generate consolidated intelligence-enriched security reports"""
    
    def __init__(self, config: Dict):
        self.config = config
    
    def generate_report(self, 
                       vulnerabilities: List[UnifiedVulnerability],
                       attack_paths: List[AttackPath]) -> ConsolidatedReport:
        """Generate comprehensive security report"""
        
        # Sort vulnerabilities by risk score
        sorted_vulns = sorted(vulnerabilities, key=lambda v: v.risk_score or 0, reverse=True)
        
        # Get top critical items
        top_count = self.config.get('prioritization', {}).get('top_critical_count', 10)
        top_critical = sorted_vulns[:top_count]
        
        # Calculate statistics
        severity_counts = self._count_by_severity(vulnerabilities)
        
        # Get unique systems and scanners
        systems = list(set(v.affected_asset for v in vulnerabilities))
        scanners = list(set(tool for v in vulnerabilities for tool in v.tool_source))
        
        # Analyze CWE distribution
        cwe_analysis = self._analyze_cwe_distribution(vulnerabilities)
        
        # Exploit availability stats
        exploit_stats = self._analyze_exploit_availability(vulnerabilities)
        
        # KEV vulnerabilities
        kev_vulns = [v.cve_id for v in vulnerabilities if v.kev_status and v.cve_id]
        
        # Generate narratives
        exec_summary = self._generate_executive_summary(vulnerabilities, attack_paths, severity_counts)
        analyst_narrative = self._generate_analyst_narrative(vulnerabilities, attack_paths)
        
        # Generate remediation roadmap
        remediation_roadmap = self._generate_remediation_roadmap(top_critical, attack_paths)
        
        # Determine scan period
        timestamps = [v.timestamp for v in vulnerabilities if v.timestamp]
        scan_period = {
            'start': min(timestamps) if timestamps else datetime.utcnow(),
            'end': max(timestamps) if timestamps else datetime.utcnow()
        }
        
        report = ConsolidatedReport(
            report_id=str(uuid.uuid4()),
            generated_at=datetime.utcnow(),
            scan_period=scan_period,
            total_vulnerabilities=len(vulnerabilities),
            critical_count=severity_counts.get('CRITICAL', 0),
            high_count=severity_counts.get('HIGH', 0),
            medium_count=severity_counts.get('MEDIUM', 0),
            low_count=severity_counts.get('LOW', 0),
            info_count=severity_counts.get('INFO', 0),
            systems_scanned=systems,
            scanners_used=scanners,
            vulnerabilities=sorted_vulns,
            attack_paths=attack_paths,
            top_critical_items=top_critical,
            most_common_cwe=cwe_analysis,
            exploit_availability_stats=exploit_stats,
            kev_vulnerabilities=kev_vulns,
            executive_summary=exec_summary,
            analyst_narrative=analyst_narrative,
            remediation_roadmap=remediation_roadmap
        )
        
        return report
    
    def _count_by_severity(self, vulnerabilities: List[UnifiedVulnerability]) -> Dict[str, int]:
        """Count vulnerabilities by severity"""
        return dict(Counter(v.severity for v in vulnerabilities))
    
    def _analyze_cwe_distribution(self, vulnerabilities: List[UnifiedVulnerability]) -> List[Dict]:
        """Analyze most common CWE categories"""
        cwe_counter = Counter(v.cwe_id for v in vulnerabilities if v.cwe_id)
        
        return [
            {'cwe_id': cwe, 'count': count}
            for cwe, count in cwe_counter.most_common(10)
        ]
    
    def _analyze_exploit_availability(self, vulnerabilities: List[UnifiedVulnerability]) -> Dict[str, int]:
        """Analyze exploit availability statistics"""
        return {
            'total_with_exploits': sum(1 for v in vulnerabilities if v.exploit_available),
            'in_kev': sum(1 for v in vulnerabilities if v.kev_status),
            'high_epss': sum(1 for v in vulnerabilities if v.epss_score and v.epss_score > 0.5),
            'critical_exploitable': sum(1 for v in vulnerabilities 
                                       if v.severity == 'CRITICAL' and v.exploit_available)
        }
    
    def _generate_executive_summary(self, 
                                   vulnerabilities: List[UnifiedVulnerability],
                                   attack_paths: List[AttackPath],
                                   severity_counts: Dict[str, int]) -> str:
        """Generate executive summary"""
        
        total = len(vulnerabilities)
        critical = severity_counts.get('CRITICAL', 0)
        high = severity_counts.get('HIGH', 0)
        
        kev_count = sum(1 for v in vulnerabilities if v.kev_status)
        exploit_count = sum(1 for v in vulnerabilities if v.exploit_available)
        
        chained_paths = sum(1 for ap in attack_paths if ap.path_type == 'CHAINED')
        
        summary = f"""EXECUTIVE SUMMARY

Security Assessment Overview:
This report consolidates findings from multiple security scanning tools, enriched with threat intelligence from NVD, EPSS, CISA KEV, and exploit databases.

Key Findings:
• Total Vulnerabilities Identified: {total}
• Critical Severity: {critical}
• High Severity: {high}
• Known Exploited Vulnerabilities (KEV): {kev_count}
• Vulnerabilities with Public Exploits: {exploit_count}
• Chained Attack Paths Identified: {chained_paths}

Risk Assessment:
"""
        
        if critical > 0 or kev_count > 0:
            summary += f"IMMEDIATE ACTION REQUIRED: {critical} critical vulnerabilities detected"
            if kev_count > 0:
                summary += f", including {kev_count} actively exploited in the wild (CISA KEV)"
            summary += ".\n\n"
        elif high > 0:
            summary += f"HIGH PRIORITY: {high} high-severity vulnerabilities require prompt remediation.\n\n"
        else:
            summary += "MODERATE RISK: No critical vulnerabilities detected, but continued monitoring recommended.\n\n"
        
        if chained_paths > 0:
            summary += f"Attack Path Analysis identified {chained_paths} potential multi-step attack chains that could lead to system compromise.\n\n"
        
        summary += "Detailed findings, attack scenarios, and prioritized remediation guidance follow in this report."
        
        return summary
    
    def _generate_analyst_narrative(self,
                                   vulnerabilities: List[UnifiedVulnerability],
                                   attack_paths: List[AttackPath]) -> str:
        """Generate detailed analyst narrative"""
        
        narrative = "THREAT ANALYST ASSESSMENT\n\n"
        
        # Threat landscape
        narrative += "Threat Landscape:\n"
        narrative += f"The security assessment identified {len(vulnerabilities)} vulnerabilities across the scanned infrastructure. "
        
        kev_vulns = [v for v in vulnerabilities if v.kev_status]
        if kev_vulns:
            narrative += f"{len(kev_vulns)} of these vulnerabilities are listed in CISA's Known Exploited Vulnerabilities catalog, "
            narrative += "indicating active exploitation by threat actors in real-world attacks. "
        
        high_epss = [v for v in vulnerabilities if v.epss_score and v.epss_score > 0.5]
        if high_epss:
            narrative += f"Additionally, {len(high_epss)} vulnerabilities have EPSS scores above 0.5, "
            narrative += "suggesting elevated probability of exploitation within the next 30 days. "
        
        narrative += "\n\n"
        
        # Attack scenarios
        if attack_paths:
            narrative += "Attack Scenarios:\n"
            narrative += f"Analysis identified {len(attack_paths)} potential attack paths. "
            
            chained = [ap for ap in attack_paths if ap.path_type == 'CHAINED']
            if chained:
                narrative += f"Of particular concern are {len(chained)} chained attack paths where multiple vulnerabilities "
                narrative += "on the same system could be exploited in sequence, potentially leading to complete system compromise. "
            
            high_likelihood = [ap for ap in attack_paths if ap.likelihood == 'HIGH']
            if high_likelihood:
                narrative += f"{len(high_likelihood)} attack paths are assessed as HIGH likelihood based on exploit availability, "
                narrative += "attack vector accessibility, and observed threat actor behavior. "
            
            narrative += "\n\n"
        
        # Business impact
        narrative += "Business Impact:\n"
        narrative += "Successful exploitation of identified vulnerabilities could result in:\n"
        narrative += "• Unauthorized access to sensitive systems and data\n"
        narrative += "• Service disruption and operational downtime\n"
        narrative += "• Data exfiltration and potential regulatory compliance violations\n"
        narrative += "• Lateral movement within the network leading to broader compromise\n"
        narrative += "• Reputational damage and loss of customer trust\n\n"
        
        # Recommendations
        narrative += "Recommendations:\n"
        narrative += "1. Prioritize remediation of KEV-listed vulnerabilities immediately\n"
        narrative += "2. Address all CRITICAL and HIGH severity findings within established SLA timeframes\n"
        narrative += "3. Implement network segmentation to limit potential lateral movement\n"
        narrative += "4. Deploy enhanced monitoring for indicators of exploitation\n"
        narrative += "5. Conduct regular vulnerability assessments and maintain patch management discipline\n"
        
        return narrative
    
    def _generate_remediation_roadmap(self,
                                     top_critical: List[UnifiedVulnerability],
                                     attack_paths: List[AttackPath]) -> List[Dict]:
        """Generate prioritized remediation roadmap"""
        
        roadmap = []
        
        # Phase 1: Immediate (KEV + Critical with exploits)
        phase1_vulns = [v for v in top_critical 
                       if v.kev_status or (v.severity == 'CRITICAL' and v.exploit_available)]
        
        if phase1_vulns:
            roadmap.append({
                'phase': 'IMMEDIATE (0-7 days)',
                'priority': 'CRITICAL',
                'vulnerabilities': [v.cve_id or v.title for v in phase1_vulns[:5]],
                'rationale': 'Active exploitation observed or high exploit availability',
                'actions': [
                    'Apply security patches immediately',
                    'Implement temporary mitigations if patches unavailable',
                    'Enable enhanced monitoring and alerting',
                    'Verify successful remediation'
                ]
            })
        
        # Phase 2: Urgent (Critical without exploits, High with exploits)
        phase2_vulns = [v for v in top_critical 
                       if v not in phase1_vulns and 
                       (v.severity == 'CRITICAL' or (v.severity == 'HIGH' and v.exploit_available))]
        
        if phase2_vulns:
            roadmap.append({
                'phase': 'URGENT (7-30 days)',
                'priority': 'HIGH',
                'vulnerabilities': [v.cve_id or v.title for v in phase2_vulns[:5]],
                'rationale': 'High severity with potential for exploitation',
                'actions': [
                    'Schedule and apply patches within SLA',
                    'Review and update security controls',
                    'Conduct targeted security testing'
                ]
            })
        
        # Phase 3: Important (High severity)
        phase3_vulns = [v for v in top_critical 
                       if v not in phase1_vulns and v not in phase2_vulns and v.severity == 'HIGH']
        
        if phase3_vulns:
            roadmap.append({
                'phase': 'IMPORTANT (30-90 days)',
                'priority': 'MEDIUM',
                'vulnerabilities': [v.cve_id or v.title for v in phase3_vulns[:5]],
                'rationale': 'High severity requiring timely remediation',
                'actions': [
                    'Include in regular patch cycle',
                    'Assess compensating controls',
                    'Document risk acceptance if remediation delayed'
                ]
            })
        
        return roadmap
    
    def export_json(self, report: ConsolidatedReport, filepath: str):
        """Export report as JSON"""
        with open(filepath, 'w') as f:
            json.dump(report.model_dump(), f, indent=2, default=str)
    
    def export_html(self, report: ConsolidatedReport, filepath: str):
        """Export report as HTML"""
        html = self._generate_html_report(report)
        with open(filepath, 'w') as f:
            f.write(html)
    
    def _generate_html_report(self, report: ConsolidatedReport) -> str:
        """Generate HTML report"""
        # Simplified HTML generation
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Security Assessment Report - {report.report_id}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        h1 {{ color: #c00; }}
        h2 {{ color: #333; border-bottom: 2px solid #c00; }}
        .critical {{ color: #c00; font-weight: bold; }}
        .high {{ color: #f60; font-weight: bold; }}
        .medium {{ color: #fc0; }}
        .summary {{ background: #f5f5f5; padding: 20px; margin: 20px 0; }}
        table {{ border-collapse: collapse; width: 100%; margin: 20px 0; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #333; color: white; }}
    </style>
</head>
<body>
    <h1>Cybersecurity Assessment Report</h1>
    <p>Report ID: {report.report_id}</p>
    <p>Generated: {report.generated_at.isoformat()}</p>
    
    <div class="summary">
        <h2>Executive Summary</h2>
        <pre>{report.executive_summary}</pre>
    </div>
    
    <h2>Vulnerability Statistics</h2>
    <ul>
        <li class="critical">Critical: {report.critical_count}</li>
        <li class="high">High: {report.high_count}</li>
        <li class="medium">Medium: {report.medium_count}</li>
        <li>Low: {report.low_count}</li>
        <li>Info: {report.info_count}</li>
    </ul>
    
    <h2>Top Critical Vulnerabilities</h2>
    <table>
        <tr>
            <th>CVE</th>
            <th>Title</th>
            <th>Severity</th>
            <th>CVSS</th>
            <th>EPSS</th>
            <th>KEV</th>
            <th>Asset</th>
        </tr>
"""
        
        for vuln in report.top_critical_items[:10]:
            severity_class = vuln.severity.lower()
            html += f"""        <tr>
            <td>{vuln.cve_id or 'N/A'}</td>
            <td>{vuln.title}</td>
            <td class="{severity_class}">{vuln.severity}</td>
            <td>{vuln.cvss_score or 'N/A'}</td>
            <td>{vuln.epss_score or 'N/A'}</td>
            <td>{'YES' if vuln.kev_status else 'NO'}</td>
            <td>{vuln.affected_asset}</td>
        </tr>
"""
        
        html += """    </table>
    
    <h2>Analyst Narrative</h2>
    <pre>{}</pre>
    
</body>
</html>""".format(report.analyst_narrative)
        
        return html
