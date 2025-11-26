"""
Threat Intelligence Enrichment Engine
"""
import requests
import time
from typing import Dict, List, Optional
from datetime import datetime, timedelta
from tenacity import retry, stop_after_attempt, wait_exponential
import yaml


class ThreatIntelligenceEnricher:
    """Enrich vulnerabilities with external threat intelligence"""
    
    def __init__(self, config_path: str = "config.yaml"):
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.ti_config = self.config.get('threat_intelligence', {})
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'CyberIntel-Aggregator/1.0'})
        
        # Cache for API responses
        self.cache = {}
        self.cache_ttl = timedelta(hours=24)
    
    def enrich_vulnerability(self, vuln: 'UnifiedVulnerability') -> 'UnifiedVulnerability':
        """Enrich a single vulnerability with TI data"""
        
        if not vuln.cve_id:
            return vuln
        
        # Check cache
        cache_key = vuln.cve_id
        if cache_key in self.cache:
            cached_data, cached_time = self.cache[cache_key]
            if datetime.utcnow() - cached_time < self.cache_ttl:
                return self._apply_enrichment(vuln, cached_data)
        
        enrichment_data = {}
        
        # NVD enrichment
        if self.ti_config.get('nvd', {}).get('enabled'):
            nvd_data = self._enrich_nvd(vuln.cve_id)
            enrichment_data['nvd'] = nvd_data
        
        # EPSS enrichment
        if self.ti_config.get('epss', {}).get('enabled'):
            epss_data = self._enrich_epss(vuln.cve_id)
            enrichment_data['epss'] = epss_data
        
        # KEV enrichment
        if self.ti_config.get('kev', {}).get('enabled'):
            kev_data = self._enrich_kev(vuln.cve_id)
            enrichment_data['kev'] = kev_data
        
        # ExploitDB enrichment
        if self.ti_config.get('exploitdb', {}).get('enabled'):
            exploit_data = self._enrich_exploitdb(vuln.cve_id)
            enrichment_data['exploitdb'] = exploit_data
        
        # Cache the results
        self.cache[cache_key] = (enrichment_data, datetime.utcnow())
        
        return self._apply_enrichment(vuln, enrichment_data)
    
    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    def _enrich_nvd(self, cve_id: str) -> Dict:
        """Fetch CVE details from NVD"""
        nvd_config = self.ti_config.get('nvd', {})
        base_url = nvd_config.get('base_url')
        api_key = nvd_config.get('api_key')
        
        headers = {}
        if api_key:
            headers['apiKey'] = api_key
        
        try:
            url = f"{base_url}?cveId={cve_id}"
            response = self.session.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                
                if data.get('vulnerabilities'):
                    cve_item = data['vulnerabilities'][0]['cve']
                    
                    # Extract CVSS
                    cvss_data = {}
                    metrics = cve_item.get('metrics', {})
                    
                    if 'cvssMetricV31' in metrics:
                        cvss_v3 = metrics['cvssMetricV31'][0]['cvssData']
                        cvss_data['score'] = cvss_v3.get('baseScore')
                        cvss_data['vector'] = cvss_v3.get('vectorString')
                        cvss_data['severity'] = cvss_v3.get('baseSeverity')
                        cvss_data['attack_vector'] = cvss_v3.get('attackVector')
                        cvss_data['attack_complexity'] = cvss_v3.get('attackComplexity')
                        cvss_data['privileges_required'] = cvss_v3.get('privilegesRequired')
                        cvss_data['user_interaction'] = cvss_v3.get('userInteraction')
                    
                    # Extract CWE
                    weaknesses = cve_item.get('weaknesses', [])
                    cwe_ids = []
                    for weakness in weaknesses:
                        for desc in weakness.get('description', []):
                            if desc.get('value', '').startswith('CWE-'):
                                cwe_ids.append(desc['value'])
                    
                    # Extract CPE
                    cpe_matches = []
                    configurations = cve_item.get('configurations', [])
                    for config in configurations:
                        for node in config.get('nodes', []):
                            for cpe_match in node.get('cpeMatch', []):
                                if cpe_match.get('vulnerable'):
                                    cpe_matches.append(cpe_match.get('criteria'))
                    
                    # References
                    references = []
                    for ref in cve_item.get('references', []):
                        references.append(ref.get('url'))
                    
                    return {
                        'cvss': cvss_data,
                        'cwe_ids': cwe_ids,
                        'cpe_matches': cpe_matches,
                        'references': references,
                        'published': cve_item.get('published'),
                        'last_modified': cve_item.get('lastModified'),
                        'description': cve_item.get('descriptions', [{}])[0].get('value', '')
                    }
            
            time.sleep(0.6)  # Rate limiting
        except Exception as e:
            print(f"NVD enrichment error for {cve_id}: {e}")
        
        return {}
    
    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    def _enrich_epss(self, cve_id: str) -> Dict:
        """Fetch EPSS score"""
        epss_config = self.ti_config.get('epss', {})
        base_url = epss_config.get('base_url')
        
        try:
            url = f"{base_url}?cve={cve_id}"
            response = self.session.get(url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                
                if data.get('data'):
                    epss_data = data['data'][0]
                    return {
                        'score': float(epss_data.get('epss', 0)),
                        'percentile': float(epss_data.get('percentile', 0)),
                        'date': epss_data.get('date')
                    }
        except Exception as e:
            print(f"EPSS enrichment error for {cve_id}: {e}")
        
        return {}
    
    def _enrich_kev(self, cve_id: str) -> Dict:
        """Check if CVE is in CISA KEV catalog"""
        kev_config = self.ti_config.get('kev', {})
        base_url = kev_config.get('base_url')
        
        # Cache KEV catalog
        if not hasattr(self, '_kev_catalog'):
            try:
                response = self.session.get(base_url, timeout=10)
                if response.status_code == 200:
                    self._kev_catalog = response.json()
                else:
                    self._kev_catalog = {'vulnerabilities': []}
            except:
                self._kev_catalog = {'vulnerabilities': []}
        
        # Search for CVE
        for vuln in self._kev_catalog.get('vulnerabilities', []):
            if vuln.get('cveID') == cve_id:
                return {
                    'in_kev': True,
                    'date_added': vuln.get('dateAdded'),
                    'due_date': vuln.get('dueDate'),
                    'required_action': vuln.get('requiredAction'),
                    'known_ransomware': vuln.get('knownRansomwareCampaignUse', False)
                }
        
        return {'in_kev': False}
    
    def _enrich_exploitdb(self, cve_id: str) -> Dict:
        """Search ExploitDB for public exploits"""
        # Note: ExploitDB doesn't have a public API, this is a simplified version
        # In production, you'd use their CSV database or scraping
        
        try:
            # Search exploit-db.com
            search_url = f"https://www.exploit-db.com/search?cve={cve_id}"
            response = self.session.get(search_url, timeout=10)
            
            if response.status_code == 200:
                # Simple check if exploits exist (would need proper parsing)
                has_exploit = 'No Results' not in response.text
                
                return {
                    'exploit_available': has_exploit,
                    'search_url': search_url
                }
        except Exception as e:
            print(f"ExploitDB enrichment error for {cve_id}: {e}")
        
        return {'exploit_available': False}
    
    def _apply_enrichment(self, vuln: 'UnifiedVulnerability', enrichment_data: Dict) -> 'UnifiedVulnerability':
        """Apply enrichment data to vulnerability"""
        
        # NVD data
        nvd = enrichment_data.get('nvd', {})
        if nvd:
            cvss = nvd.get('cvss', {})
            if cvss.get('score') and not vuln.cvss_score:
                vuln.cvss_score = cvss['score']
            if cvss.get('vector'):
                vuln.cvss_vector = cvss['vector']
            if cvss.get('attack_vector'):
                vuln.attack_vector = cvss['attack_vector']
            if cvss.get('attack_complexity'):
                vuln.attack_complexity = cvss['attack_complexity']
            if cvss.get('privileges_required'):
                vuln.privileges_required = cvss['privileges_required']
            if cvss.get('user_interaction'):
                vuln.user_interaction = cvss['user_interaction']
            
            if nvd.get('cwe_ids') and not vuln.cwe_id:
                vuln.cwe_id = nvd['cwe_ids'][0]
            
            if nvd.get('cpe_matches'):
                vuln.cpe_match = nvd['cpe_matches']
            
            if nvd.get('references'):
                vuln.references.extend(nvd['references'])
            
            if nvd.get('published'):
                vuln.nvd_published_date = datetime.fromisoformat(nvd['published'].replace('Z', '+00:00'))
            if nvd.get('last_modified'):
                vuln.nvd_last_modified = datetime.fromisoformat(nvd['last_modified'].replace('Z', '+00:00'))
        
        # EPSS data
        epss = enrichment_data.get('epss', {})
        if epss.get('score'):
            vuln.epss_score = epss['score']
        
        # KEV data
        kev = enrichment_data.get('kev', {})
        vuln.kev_status = kev.get('in_kev', False)
        
        # ExploitDB data
        exploitdb = enrichment_data.get('exploitdb', {})
        if exploitdb.get('exploit_available'):
            vuln.exploit_available = True
            vuln.exploitdb_reference = exploitdb.get('search_url')
        
        return vuln
