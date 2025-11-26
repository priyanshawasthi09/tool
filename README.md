# CyberIntel Aggregator - Phase 2 Prototype

## 🎯 Overview

**Enterprise-grade cybersecurity intelligence aggregation, normalization, enrichment, correlation, and AI-powered attack path reasoning system.**

The CyberIntel Aggregator is a complete Phase-2 prototype that transforms raw vulnerability scan data from multiple security tools into actionable, intelligence-enriched security reports with AI-generated attack paths and prioritized remediation guidance.

## ✨ Key Features

### 🔄 Multi-Scanner Aggregation
- **Trivy**: Container and filesystem vulnerability scanning
- **OpenVAS**: Comprehensive network vulnerability assessment
- **Nmap**: Network discovery with NSE vulnerability scripts
- **Nuclei**: Fast template-based vulnerability scanning
- **Extensible**: Easy to add new scanner parsers

### 🎯 Unified Normalization
- Converts all scanner outputs to a strict unified schema
- Handles missing fields, duplicates, and conflicting data
- Merges evidence from multiple sources
- Maintains data quality and consistency

### 🌐 Threat Intelligence Enrichment
- **NVD**: CVSS scores, CWE mappings, CPE matches, references
- **EPSS**: Exploitation probability scoring
- **CISA KEV**: Known Exploited Vulnerabilities catalog
- **ExploitDB**: Public exploit availability
- **Rapid7/Metasploit**: Module references

### 🔗 Smart Correlation
- Deduplicates findings across scanners
- Merges conflicting severity values intelligently
- Combines evidence from multiple sources
- Calculates composite risk scores

### 🤖 AI-Powered Attack Path Generation
- **Single Vulnerability Paths**: Individual exploitation scenarios
- **Chained Attack Paths**: Multi-step exploit flows
- **MITRE ATT&CK Mapping**: Tactics and techniques
- **Realistic Scenarios**: Grounded in actual CVE capabilities
- **No Hallucination**: Deterministic fallback when LLM unavailable

### 📊 Comprehensive Reporting
- **Executive Summary**: High-level risk assessment
- **Detailed Findings**: Complete vulnerability tables
- **Attack Path Analysis**: Step-by-step exploit scenarios
- **Analyst Narrative**: Business impact and threat landscape
- **Remediation Roadmap**: Phased, prioritized action plan
- **Multiple Formats**: JSON, HTML (PDF extensible)

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Scanner Outputs                          │
│  (Trivy, OpenVAS, Nmap, Nuclei, Wapiti, Nikto, etc.)       │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│                  Parser Layer                                │
│  • Auto-detect scanner type                                  │
│  • Parse to unified schema                                   │
│  • Handle format variations                                  │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│              Correlation Engine                              │
│  • Deduplicate findings                                      │
│  • Merge evidence from multiple scanners                     │
│  • Resolve conflicts                                         │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│            Enrichment Engine                                 │
│  • Query NVD for CVSS, CWE, CPE                             │
│  • Fetch EPSS scores                                         │
│  • Check CISA KEV catalog                                    │
│  • Search ExploitDB                                          │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│              Risk Scoring                                    │
│  • Calculate composite risk scores                           │
│  • Prioritize by multiple factors                            │
│  • Rank vulnerabilities                                      │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│          Attack Path Generation                              │
│  • Single vulnerability paths                                │
│  • Chained attack scenarios                                  │
│  • AI-powered narrative                                      │
│  • MITRE ATT&CK mapping                                      │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│              Report Generation                               │
│  • Executive summary                                         │
│  • Detailed findings                                         │
│  • Attack paths                                              │
│  • Remediation roadmap                                       │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│                  Output                                      │
│  • JSON report                                               │
│  • HTML report                                               │
│  • API response                                              │
└─────────────────────────────────────────────────────────────┘
```

## 🚀 Quick Start

### Installation

```bash
# Install dependencies
pip install -r requirements.txt

# Optional: Set API keys for enhanced functionality
export NVD_API_KEY="your-nvd-api-key"
export OPENAI_API_KEY="your-openai-key"
```

### Basic Usage

```bash
# Run full pipeline on scanner outputs
python main.py --input-dir ./scans --output report.json

# Generate both JSON and HTML reports
python main.py --input-dir ./scans --output report.json --format both

# Use custom configuration
python main.py --input-dir ./scans --config config.local.yaml
```

### Test with Examples

```bash
# Run test suite with example data
python test_pipeline.py
```

### API Server

```bash
# Start REST API server
python api.py

# Or with uvicorn
uvicorn api:app --host 0.0.0.0 --port 8000
```

## 📁 Project Structure

```
cyberintel-aggregator/
├── main.py                 # CLI entry point
├── api.py                  # REST API server
├── pipeline.py             # Main ETL orchestrator
├── schema.py               # Unified data models
├── enrichment.py           # Threat intelligence enrichment
├── correlation.py          # Deduplication and risk scoring
├── attack_path_engine.py   # AI-powered attack path generation
├── reporting.py            # Report generation
├── config.yaml             # Configuration
├── requirements.txt        # Python dependencies
├── parsers/
│   ├── __init__.py
│   ├── base.py            # Base parser interface
│   ├── trivy.py           # Trivy parser
│   ├── openvas.py         # OpenVAS parser
│   ├── nmap.py            # Nmap parser
│   └── nuclei.py          # Nuclei parser
├── examples/
│   ├── trivy_example.json
│   ├── nuclei_example.json
│   └── nmap_example.xml
├── test_pipeline.py        # Test suite
├── README.md
├── ARCHITECTURE.md         # Detailed architecture docs
└── USAGE_GUIDE.md          # Comprehensive usage guide
```

## 📊 Risk Scoring Algorithm

```
Risk Score = (CVSS × 0.30) + (EPSS × 0.25) + (KEV × 0.20) + 
             (Exploit Available × 0.15) + (Asset Importance × 0.10)
```

**Factors:**
- **CVSS Score (30%)**: Industry-standard severity metric
- **EPSS Score (25%)**: Probability of exploitation in next 30 days
- **KEV Status (20%)**: Known active exploitation by threat actors
- **Exploit Availability (15%)**: Public exploit code exists
- **Asset Importance (10%)**: Business criticality of affected system

## 🎯 Attack Path Types

### Single Vulnerability Paths
- Individual exploitation scenarios
- Prerequisites and impact
- MITRE ATT&CK mapping
- Remediation guidance

### Chained Attack Paths
- Multi-step exploit flows
- Initial Access → Privilege Escalation → Lateral Movement → Impact
- Realistic attack progression
- Compound risk assessment

## 📖 Documentation

- **[ARCHITECTURE.md](ARCHITECTURE.md)**: Detailed system architecture and design
- **[USAGE_GUIDE.md](USAGE_GUIDE.md)**: Comprehensive usage instructions and examples
- **[DEPLOYMENT.md](DEPLOYMENT.md)**: Production deployment guide
- **[QUICK_REFERENCE.md](QUICK_REFERENCE.md)**: Quick reference card
- **[config.yaml](config.yaml)**: Configuration reference

## 🔧 Configuration

Edit `config.yaml` to customize:

```yaml
threat_intelligence:
  nvd:
    enabled: true
    api_key: ""  # Recommended for higher rate limits
  epss:
    enabled: true
  kev:
    enabled: true

llm:
  provider: "openai"
  model: "gpt-4"
  temperature: 0.3

risk_scoring:
  cvss_weight: 0.30
  epss_weight: 0.25
  kev_weight: 0.20
  exploit_available_weight: 0.15
  asset_importance_weight: 0.10
```

## 🌐 API Endpoints

```
POST   /api/v1/scan/upload        - Upload scanner files for processing
GET    /api/v1/scan/{id}/status   - Check processing status
GET    /api/v1/scan/{id}/report   - Download generated report
POST   /api/v1/parse               - Parse single scanner file
GET    /api/v1/scanners            - List supported scanners
```

## 📝 Example Report Output

```json
{
  "report_id": "550e8400-e29b-41d4-a716-446655440000",
  "generated_at": "2024-01-15T10:30:00Z",
  "total_vulnerabilities": 47,
  "critical_count": 5,
  "high_count": 12,
  "kev_vulnerabilities": ["CVE-2021-44228", "CVE-2023-22515"],
  "attack_paths": [
    {
      "path_type": "CHAINED",
      "vulnerabilities": ["CVE-2021-44228", "CVE-2023-5678"],
      "narrative": "Attacker exploits Log4Shell for initial access...",
      "mitre_techniques": ["T1190", "T1068", "T1486"],
      "likelihood": "HIGH",
      "remediation_priority": 10
    }
  ],
  "executive_summary": "...",
  "remediation_roadmap": [...]
}
```

## 🧪 Testing

```bash
# Run full test suite
python test_pipeline.py

# Test individual parsers
python -c "from parsers import TrivyParser; ..."

# Validate with example data
python main.py --input-dir examples --output test_report.json
```

## 🔒 Security & Quality

- ✅ **No Hallucination**: AI reasoning grounded in actual CVE data
- ✅ **Deterministic Fallback**: Works without LLM access
- ✅ **Input Validation**: Pydantic schema validation
- ✅ **Rate Limiting**: Respects TI source API limits
- ✅ **Caching**: 24-hour cache for API responses
- ✅ **Error Handling**: Graceful degradation

## 🚀 Future Enhancements

- [ ] Database backend (PostgreSQL/MongoDB)
- [ ] Historical vulnerability tracking
- [ ] Compliance mapping (PCI-DSS, HIPAA, SOC2)
- [ ] Interactive dashboards
- [ ] Webhook/email alerting
- [ ] CI/CD pipeline integration
- [ ] Docker containerization
- [ ] Additional scanner support (Wapiti, Nikto, Arachni)

## 📄 License

[Your License Here]

## 🤝 Contributing

Contributions welcome! Please see CONTRIBUTING.md for guidelines.

## 📧 Support

For issues, questions, or feature requests, please open a GitHub issue.
