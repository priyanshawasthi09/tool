"""
AI-Powered Attack Path Generation Engine
"""
import json
from typing import List, Dict, Optional
from collections import defaultdict
import yaml
from schema import UnifiedVulnerability, AttackPath


class AttackPathEngine:
    """Generate realistic attack paths using AI reasoning"""
    
    def __init__(self, config_path: str = "config.yaml", llm_client=None):
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.llm_config = self.config.get('llm', {})
        self.llm_client = llm_client
        
        # MITRE ATT&CK mapping
        self.mitre_tactics = [
            "Initial Access", "Execution", "Persistence", "Privilege Escalation",
            "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
            "Collection", "Command and Control", "Exfiltration", "Impact"
        ]
    
    def generate_attack_paths(self, vulnerabilities: List[UnifiedVulnerability]) -> List[AttackPath]:
        """Generate both single and chained attack paths"""
        
        attack_paths = []
        
        # Generate single-vulnerability attack paths for critical/high vulns
        for vuln in vulnerabilities:
            if vuln.severity in ['CRITICAL', 'HIGH']:
                single_path = self._generate_single_attack_path(vuln)
                if single_path:
                    attack_paths.append(single_path)
        
        # Generate chained attack paths
        chained_paths = self._generate_chained_attack_paths(vulnerabilities)
        attack_paths.extend(chained_paths)
        
        return attack_paths
    
    def _generate_single_attack_path(self, vuln: UnifiedVulnerability) -> Optional[AttackPath]:
        """Generate attack path for a single vulnerability"""
        
        # Build context for LLM
        context = self._build_vulnerability_context(vuln)
        
        # Generate attack narrative using LLM
        prompt = self._build_single_attack_prompt(context)
        
        try:
            response = self._call_llm(prompt)
            parsed = self._parse_attack_path_response(response)
            
            # Create AttackPath object
            attack_path = AttackPath(
                path_id=f"single_{vuln.cve_id or vuln.title[:20]}",
                path_type="SINGLE",
                vulnerabilities=[vuln.cve_id] if vuln.cve_id else [vuln.title],
                steps=parsed.get('steps', []),
                initial_access=parsed.get('initial_access'),
                privilege_escalation=parsed.get('privilege_escalation'),
                impact=parsed.get('impact'),
                mitre_tactics=parsed.get('mitre_tactics', []),
                mitre_techniques=parsed.get('mitre_techniques', []),
                narrative=parsed.get('narrative', ''),
                prerequisites=parsed.get('prerequisites', []),
                likelihood=self._assess_likelihood(vuln),
                business_impact=parsed.get('business_impact', ''),
                remediation_priority=self._calculate_remediation_priority(vuln),
                remediation_steps=parsed.get('remediation_steps', [])
            )
            
            return attack_path
            
        except Exception as e:
            print(f"Error generating single attack path: {e}")
            return None
    
    def _generate_chained_attack_paths(self, vulnerabilities: List[UnifiedVulnerability]) -> List[AttackPath]:
        """Generate multi-step chained attack paths"""
        
        chained_paths = []
        
        # Group vulnerabilities by affected asset
        asset_vulns = defaultdict(list)
        for vuln in vulnerabilities:
            asset_vulns[vuln.affected_asset].append(vuln)
        
        # For each asset with multiple vulnerabilities, try to chain them
        for asset, vulns in asset_vulns.items():
            if len(vulns) >= 2:
                # Sort by attack progression potential
                sorted_vulns = self._sort_for_attack_chain(vulns)
                
                # Try to build a realistic chain
                chain = self._build_attack_chain(sorted_vulns, asset)
                if chain:
                    chained_paths.append(chain)
        
        return chained_paths
    
    def _sort_for_attack_chain(self, vulns: List[UnifiedVulnerability]) -> List[UnifiedVulnerability]:
        """Sort vulnerabilities by typical attack progression"""
        
        # Prioritize by attack vector and typical progression
        def attack_order(vuln):
            order = 0
            
            # Network-accessible vulnerabilities first (initial access)
            if vuln.attack_vector == 'NETWORK':
                order += 1000
            
            # Then privilege escalation
            if 'privilege' in vuln.title.lower() or 'escalation' in vuln.title.lower():
                order += 500
            
            # High severity first
            severity_order = {'CRITICAL': 400, 'HIGH': 300, 'MEDIUM': 200, 'LOW': 100}
            order += severity_order.get(vuln.severity, 0)
            
            # Exploitable vulnerabilities
            if vuln.exploit_available:
                order += 50
            
            return -order  # Negative for descending sort
        
        return sorted(vulns, key=attack_order)
    
    def _build_attack_chain(self, vulns: List[UnifiedVulnerability], asset: str) -> Optional[AttackPath]:
        """Build a chained attack path from multiple vulnerabilities"""
        
        if len(vulns) < 2:
            return None
        
        # Select up to 4 vulnerabilities for the chain
        chain_vulns = vulns[:4]
        
        # Build context
        context = {
            'asset': asset,
            'vulnerabilities': [self._build_vulnerability_context(v) for v in chain_vulns]
        }
        
        # Generate chained attack narrative
        prompt = self._build_chained_attack_prompt(context)
        
        try:
            response = self._call_llm(prompt)
            parsed = self._parse_attack_path_response(response)
            
            cve_ids = [v.cve_id for v in chain_vulns if v.cve_id]
            
            attack_path = AttackPath(
                path_id=f"chain_{asset}_{len(cve_ids)}",
                path_type="CHAINED",
                vulnerabilities=cve_ids,
                steps=parsed.get('steps', []),
                initial_access=parsed.get('initial_access'),
                privilege_escalation=parsed.get('privilege_escalation'),
                lateral_movement=parsed.get('lateral_movement'),
                impact=parsed.get('impact'),
                mitre_tactics=parsed.get('mitre_tactics', []),
                mitre_techniques=parsed.get('mitre_techniques', []),
                narrative=parsed.get('narrative', ''),
                prerequisites=parsed.get('prerequisites', []),
                likelihood=self._assess_chain_likelihood(chain_vulns),
                business_impact=parsed.get('business_impact', ''),
                remediation_priority=max(self._calculate_remediation_priority(v) for v in chain_vulns),
                remediation_steps=parsed.get('remediation_steps', [])
            )
            
            return attack_path
            
        except Exception as e:
            print(f"Error generating chained attack path: {e}")
            return None
    
    def _build_vulnerability_context(self, vuln: UnifiedVulnerability) -> Dict:
        """Build context dictionary for a vulnerability"""
        return {
            'cve_id': vuln.cve_id,
            'title': vuln.title,
            'description': vuln.description[:500],
            'cvss_score': vuln.cvss_score,
            'severity': vuln.severity,
            'attack_vector': vuln.attack_vector,
            'affected_component': vuln.affected_component,
            'exploit_available': vuln.exploit_available,
            'kev_status': vuln.kev_status,
            'cwe_id': vuln.cwe_id
        }
    
    def _build_single_attack_prompt(self, context: Dict) -> str:
        """Build LLM prompt for single vulnerability attack path"""
        return f"""You are a cybersecurity analyst. Analyze this vulnerability and generate a realistic attack path.

Vulnerability Details:
- CVE: {context.get('cve_id', 'N/A')}
- Title: {context['title']}
- Description: {context['description']}
- CVSS Score: {context.get('cvss_score', 'N/A')}
- Severity: {context['severity']}
- Attack Vector: {context.get('attack_vector', 'N/A')}
- Component: {context['affected_component']}
- Exploit Available: {context['exploit_available']}
- In CISA KEV: {context['kev_status']}

Generate a realistic attack scenario in JSON format with:
1. steps: Array of attack steps with description and mitre_technique
2. initial_access: How attacker gains initial access
3. privilege_escalation: How privileges are escalated (if applicable)
4. impact: Final impact of successful exploitation
5. mitre_tactics: Relevant MITRE ATT&CK tactics
6. mitre_techniques: Relevant MITRE ATT&CK technique IDs (e.g., T1190)
7. narrative: Detailed attack scenario (2-3 paragraphs)
8. prerequisites: What attacker needs before exploitation
9. business_impact: Business consequences
10. remediation_steps: Specific remediation actions

Be realistic and grounded in actual CVE capabilities. Do not hallucinate."""
    
    def _build_chained_attack_prompt(self, context: Dict) -> str:
        """Build LLM prompt for chained attack path"""
        
        vuln_summary = "\n".join([
            f"- {v['cve_id'] or v['title']}: {v['severity']} severity, {v['affected_component']}"
            for v in context['vulnerabilities']
        ])
        
        return f"""You are a cybersecurity analyst. Analyze these vulnerabilities on the same system and generate a realistic chained attack path.

Target System: {context['asset']}

Vulnerabilities:
{vuln_summary}

Generate a realistic multi-step attack chain in JSON format with:
1. steps: Array of attack steps showing progression through vulnerabilities
2. initial_access: How attacker gains initial foothold
3. privilege_escalation: How privileges are escalated
4. lateral_movement: How attacker moves within the network (if applicable)
5. impact: Final impact of the attack chain
6. mitre_tactics: Relevant MITRE ATT&CK tactics in order
7. mitre_techniques: Relevant MITRE ATT&CK technique IDs
8. narrative: Detailed attack chain scenario (3-4 paragraphs)
9. prerequisites: What attacker needs
10. business_impact: Business consequences
11. remediation_steps: Prioritized remediation actions

Show realistic progression: Initial Access → Exploitation → Privilege Escalation → Impact
Be grounded in actual vulnerability capabilities."""
    
    def _call_llm(self, prompt: str) -> str:
        """Call LLM API for attack path generation"""
        
        if self.llm_client:
            return self.llm_client.generate(prompt)
        
        # Fallback: Generate structured response without LLM
        return self._generate_fallback_response(prompt)
    
    def _generate_fallback_response(self, prompt: str) -> str:
        """Generate basic attack path without LLM"""
        
        # Extract CVE from prompt
        import re
        cve_match = re.search(r'CVE-\d{4}-\d{4,}', prompt)
        cve = cve_match.group(0) if cve_match else "Unknown"
        
        fallback = {
            "steps": [
                {"step": 1, "description": "Reconnaissance and vulnerability scanning", "mitre_technique": "T1595"},
                {"step": 2, "description": f"Exploit {cve} vulnerability", "mitre_technique": "T1190"},
                {"step": 3, "description": "Establish persistence", "mitre_technique": "T1053"},
                {"step": 4, "description": "Execute impact", "mitre_technique": "T1486"}
            ],
            "initial_access": f"Exploit publicly accessible vulnerability {cve}",
            "privilege_escalation": "Leverage vulnerability to gain elevated privileges",
            "impact": "Potential system compromise, data exfiltration, or service disruption",
            "mitre_tactics": ["Initial Access", "Execution", "Persistence", "Impact"],
            "mitre_techniques": ["T1190", "T1053", "T1486"],
            "narrative": f"An attacker identifies {cve} through reconnaissance. They exploit the vulnerability to gain initial access, establish persistence, and potentially cause significant impact to the system.",
            "prerequisites": ["Network access to vulnerable system", "Exploit code or tool"],
            "business_impact": "System compromise could lead to data breach, service disruption, and reputational damage",
            "remediation_steps": [
                "Apply security patches immediately",
                "Implement network segmentation",
                "Enable monitoring and alerting",
                "Conduct security assessment"
            ]
        }
        
        return json.dumps(fallback)
    
    def _parse_attack_path_response(self, response: str) -> Dict:
        """Parse LLM response into structured format"""
        try:
            # Try to parse as JSON
            return json.loads(response)
        except:
            # If not JSON, try to extract structured data
            return {
                "steps": [],
                "narrative": response[:1000],
                "mitre_tactics": [],
                "mitre_techniques": [],
                "prerequisites": [],
                "remediation_steps": []
            }
    
    def _assess_likelihood(self, vuln: UnifiedVulnerability) -> str:
        """Assess exploitation likelihood"""
        score = 0
        
        if vuln.kev_status:
            score += 3
        if vuln.exploit_available:
            score += 2
        if vuln.attack_vector == 'NETWORK':
            score += 2
        if vuln.epss_score and vuln.epss_score > 0.5:
            score += 2
        if vuln.severity == 'CRITICAL':
            score += 1
        
        if score >= 6:
            return "HIGH"
        elif score >= 3:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _assess_chain_likelihood(self, vulns: List[UnifiedVulnerability]) -> str:
        """Assess likelihood of chained attack"""
        # Chained attacks are generally less likely
        individual_likelihoods = [self._assess_likelihood(v) for v in vulns]
        
        if all(l == "HIGH" for l in individual_likelihoods):
            return "HIGH"
        elif any(l == "HIGH" for l in individual_likelihoods):
            return "MEDIUM"
        else:
            return "LOW"
    
    def _calculate_remediation_priority(self, vuln: UnifiedVulnerability) -> int:
        """Calculate remediation priority (1-10, 10 being highest)"""
        priority = 5  # Base priority
        
        if vuln.kev_status:
            priority += 3
        if vuln.exploit_available:
            priority += 2
        if vuln.severity == 'CRITICAL':
            priority += 2
        elif vuln.severity == 'HIGH':
            priority += 1
        if vuln.epss_score and vuln.epss_score > 0.7:
            priority += 1
        
        return min(priority, 10)
