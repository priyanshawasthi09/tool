"""
Main ETL Pipeline Orchestrator
"""
import json
import os
from typing import List, Dict, Any
from pathlib import Path
import yaml

from schema import UnifiedVulnerability
from parsers import TrivyParser, OpenVASParser, NmapParser, NucleiParser
from enrichment import ThreatIntelligenceEnricher
from correlation import VulnerabilityCorrelator
from attack_path_engine import AttackPathEngine
from reporting import ReportGenerator


class CyberIntelPipeline:
    """Main pipeline for vulnerability aggregation and intelligence enrichment"""
    
    def __init__(self, config_path: str = "config.yaml"):
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        # Initialize components
        self.parsers = {
            'trivy': TrivyParser(),
            'openvas': OpenVASParser(),
            'nmap': NmapParser(),
            'nuclei': NucleiParser()
        }
        
        self.enricher = ThreatIntelligenceEnricher(config_path)
        self.correlator = VulnerabilityCorrelator()
        self.attack_path_engine = AttackPathEngine(config_path)
        self.report_generator = ReportGenerator(self.config)
    
    def run(self, input_dir: str, output_path: str = "report.json"):
        """
        Run the complete pipeline
        
        Args:
            input_dir: Directory containing scanner output files
            output_path: Path for output report
        """
        
        print("=" * 60)
        print("CyberIntel Aggregator - Phase 2 Pipeline")
        print("=" * 60)
        
        # Phase A: Parse scanner outputs
        print("\n[Phase A] Parsing scanner outputs...")
        raw_vulnerabilities = self._parse_scanner_outputs(input_dir)
        print(f"  ✓ Parsed {len(raw_vulnerabilities)} raw findings")
        
        # Phase B: Normalize and correlate
        print("\n[Phase B] Normalizing and correlating...")
        correlated_vulns = self.correlator.correlate(raw_vulnerabilities)
        print(f"  ✓ Correlated to {len(correlated_vulns)} unique vulnerabilities")
        
        # Phase C: Enrich with threat intelligence
        print("\n[Phase C] Enriching with threat intelligence...")
        enriched_vulns = self._enrich_vulnerabilities(correlated_vulns)
        print(f"  ✓ Enriched {len(enriched_vulns)} vulnerabilities")
        
        # Phase D: Calculate risk scores
        print("\n[Phase D] Calculating risk scores...")
        scored_vulns = self.correlator.calculate_risk_scores(enriched_vulns, self.config)
        print(f"  ✓ Calculated risk scores")
        
        # Phase E: Generate attack paths
        print("\n[Phase E] Generating attack paths...")
        attack_paths = self.attack_path_engine.generate_attack_paths(scored_vulns)
        print(f"  ✓ Generated {len(attack_paths)} attack paths")
        
        # Phase F: Generate consolidated report
        print("\n[Phase F] Generating consolidated report...")
        report = self.report_generator.generate_report(scored_vulns, attack_paths)
        print(f"  ✓ Report generated: {report.report_id}")
        
        # Export report
        print(f"\n[Export] Saving report to {output_path}...")
        self.report_generator.export_json(report, output_path)
        
        # Also generate HTML if configured
        if self.config.get('output', {}).get('format') == 'html':
            html_path = output_path.replace('.json', '.html')
            self.report_generator.export_html(report, html_path)
            print(f"  ✓ HTML report: {html_path}")
        
        print("\n" + "=" * 60)
        print("Pipeline Complete!")
        print("=" * 60)
        print(f"\nSummary:")
        print(f"  Total Vulnerabilities: {report.total_vulnerabilities}")
        print(f"  Critical: {report.critical_count}")
        print(f"  High: {report.high_count}")
        print(f"  KEV Vulnerabilities: {len(report.kev_vulnerabilities)}")
        print(f"  Attack Paths: {len(attack_paths)}")
        print(f"\nReport saved to: {output_path}")
        
        return report
    
    def _parse_scanner_outputs(self, input_dir: str) -> List[UnifiedVulnerability]:
        """Parse all scanner outputs in directory"""
        
        vulnerabilities = []
        input_path = Path(input_dir)
        
        if not input_path.exists():
            print(f"  ⚠ Input directory not found: {input_dir}")
            return vulnerabilities
        
        for file_path in input_path.rglob('*'):
            if not file_path.is_file():
                continue
            
            # Detect scanner type from filename or content
            scanner_type = self._detect_scanner_type(file_path)
            
            if scanner_type and scanner_type in self.parsers:
                print(f"  • Parsing {file_path.name} as {scanner_type}...")
                try:
                    raw_data = self._load_file(file_path)
                    parser = self.parsers[scanner_type]
                    vulns = parser.parse(raw_data)
                    vulnerabilities.extend(vulns)
                    print(f"    Found {len(vulns)} findings")
                except Exception as e:
                    print(f"    ✗ Error parsing {file_path.name}: {e}")
        
        return vulnerabilities
    
    def _detect_scanner_type(self, file_path: Path) -> str:
        """Detect scanner type from filename or content"""
        
        filename = file_path.name.lower()
        
        # Filename-based detection
        if 'trivy' in filename:
            return 'trivy'
        elif 'openvas' in filename:
            return 'openvas'
        elif 'nmap' in filename:
            return 'nmap'
        elif 'nuclei' in filename:
            return 'nuclei'
        
        # Extension-based hints
        if filename.endswith('.xml'):
            # Could be OpenVAS or Nmap
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    content = f.read(1000)
                    if 'nmaprun' in content:
                        return 'nmap'
                    elif 'openvas' in content.lower():
                        return 'openvas'
            except:
                pass
        
        elif filename.endswith('.json'):
            # Could be Trivy or Nuclei
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    content = f.read(1000)
                    if 'Results' in content and 'Vulnerabilities' in content:
                        return 'trivy'
                    elif 'template-id' in content or 'templateID' in content:
                        return 'nuclei'
            except:
                pass
        
        return None
    
    def _load_file(self, file_path: Path) -> Any:
        """Load scanner output file"""
        
        with open(file_path, 'r', encoding='utf-8') as f:
            if file_path.suffix == '.json':
                return json.load(f)
            else:
                return f.read()
    
    def _enrich_vulnerabilities(self, vulnerabilities: List[UnifiedVulnerability]) -> List[UnifiedVulnerability]:
        """Enrich vulnerabilities with threat intelligence"""
        
        enriched = []
        total = len(vulnerabilities)
        
        for i, vuln in enumerate(vulnerabilities, 1):
            if i % 10 == 0:
                print(f"  • Enriching {i}/{total}...")
            
            try:
                enriched_vuln = self.enricher.enrich_vulnerability(vuln)
                enriched.append(enriched_vuln)
            except Exception as e:
                print(f"  ⚠ Error enriching {vuln.cve_id}: {e}")
                enriched.append(vuln)
        
        return enriched
    
    def process_single_file(self, file_path: str, scanner_type: str) -> List[UnifiedVulnerability]:
        """Process a single scanner output file"""
        
        if scanner_type not in self.parsers:
            raise ValueError(f"Unknown scanner type: {scanner_type}")
        
        raw_data = self._load_file(Path(file_path))
        parser = self.parsers[scanner_type]
        return parser.parse(raw_data)
