"""
Test Script for CyberIntel Aggregator Pipeline
"""
import json
from pipeline import CyberIntelPipeline


def test_pipeline():
    """Test the complete pipeline with example data"""
    
    print("=" * 70)
    print("CyberIntel Aggregator - Pipeline Test")
    print("=" * 70)
    
    # Initialize pipeline
    print("\n[1] Initializing pipeline...")
    pipeline = CyberIntelPipeline()
    print("  ✓ Pipeline initialized")
    
    # Run pipeline on example data
    print("\n[2] Running pipeline on example scanner outputs...")
    try:
        report = pipeline.run(
            input_dir="examples",
            output_path="test_report.json"
        )
        
        print("\n" + "=" * 70)
        print("TEST RESULTS")
        print("=" * 70)
        
        print(f"\n📊 Vulnerability Statistics:")
        print(f"  • Total Vulnerabilities: {report.total_vulnerabilities}")
        print(f"  • Critical: {report.critical_count}")
        print(f"  • High: {report.high_count}")
        print(f"  • Medium: {report.medium_count}")
        print(f"  • Low: {report.low_count}")
        
        print(f"\n🎯 Threat Intelligence:")
        print(f"  • KEV Vulnerabilities: {len(report.kev_vulnerabilities)}")
        print(f"  • With Public Exploits: {report.exploit_availability_stats['total_with_exploits']}")
        print(f"  • High EPSS Score: {report.exploit_availability_stats['high_epss']}")
        
        print(f"\n🔗 Attack Path Analysis:")
        print(f"  • Total Attack Paths: {len(report.attack_paths)}")
        single_paths = sum(1 for ap in report.attack_paths if ap.path_type == 'SINGLE')
        chained_paths = sum(1 for ap in report.attack_paths if ap.path_type == 'CHAINED')
        print(f"  • Single Vulnerability Paths: {single_paths}")
        print(f"  • Chained Attack Paths: {chained_paths}")
        
        print(f"\n🔝 Top Critical Vulnerabilities:")
        for i, vuln in enumerate(report.top_critical_items[:5], 1):
            print(f"  {i}. {vuln.cve_id or vuln.title}")
            print(f"     Severity: {vuln.severity} | CVSS: {vuln.cvss_score or 'N/A'} | "
                  f"Risk Score: {vuln.risk_score or 'N/A'}")
            print(f"     Asset: {vuln.affected_asset}")
            if vuln.kev_status:
                print(f"     ⚠️  IN CISA KEV CATALOG")
            if vuln.exploit_available:
                print(f"     ⚠️  PUBLIC EXPLOIT AVAILABLE")
        
        print(f"\n📈 Scanner Coverage:")
        for scanner in report.scanners_used:
            count = sum(1 for v in report.vulnerabilities if scanner in v.tool_source)
            print(f"  • {scanner}: {count} findings")
        
        print(f"\n🛡️ Remediation Roadmap:")
        for phase in report.remediation_roadmap:
            print(f"\n  {phase['phase']} - Priority: {phase['priority']}")
            print(f"  Vulnerabilities: {len(phase['vulnerabilities'])}")
            print(f"  Rationale: {phase['rationale']}")
        
        print("\n" + "=" * 70)
        print("✅ TEST PASSED - Pipeline executed successfully!")
        print("=" * 70)
        print(f"\nFull report saved to: test_report.json")
        
        # Test HTML export
        print("\n[3] Testing HTML export...")
        pipeline.report_generator.export_html(report, "test_report.html")
        print("  ✓ HTML report saved to: test_report.html")
        
        return True
        
    except Exception as e:
        print(f"\n❌ TEST FAILED: {e}")
        import traceback
        traceback.print_exc()
        return False


def test_individual_parsers():
    """Test individual parser components"""
    
    print("\n" + "=" * 70)
    print("Testing Individual Parsers")
    print("=" * 70)
    
    from parsers import TrivyParser, NucleiParser, NmapParser
    
    # Test Trivy parser
    print("\n[Trivy Parser]")
    try:
        with open("examples/trivy_example.json", 'r') as f:
            trivy_data = json.load(f)
        
        parser = TrivyParser()
        vulns = parser.parse(trivy_data)
        print(f"  ✓ Parsed {len(vulns)} vulnerabilities")
        for v in vulns:
            print(f"    - {v.cve_id}: {v.severity} ({v.cvss_score})")
    except Exception as e:
        print(f"  ✗ Error: {e}")
    
    # Test Nuclei parser
    print("\n[Nuclei Parser]")
    try:
        with open("examples/nuclei_example.json", 'r') as f:
            nuclei_data = json.load(f)
        
        parser = NucleiParser()
        vulns = parser.parse(nuclei_data)
        print(f"  ✓ Parsed {len(vulns)} vulnerabilities")
        for v in vulns:
            print(f"    - {v.cve_id or v.title}: {v.severity}")
    except Exception as e:
        print(f"  ✗ Error: {e}")
    
    # Test Nmap parser
    print("\n[Nmap Parser]")
    try:
        with open("examples/nmap_example.xml", 'r') as f:
            nmap_data = f.read()
        
        parser = NmapParser()
        vulns = parser.parse(nmap_data)
        print(f"  ✓ Parsed {len(vulns)} vulnerabilities")
        for v in vulns:
            print(f"    - {v.cve_id or v.title}: {v.affected_asset}")
    except Exception as e:
        print(f"  ✗ Error: {e}")


if __name__ == '__main__':
    # Test individual parsers first
    test_individual_parsers()
    
    # Test full pipeline
    print("\n")
    success = test_pipeline()
    
    exit(0 if success else 1)
