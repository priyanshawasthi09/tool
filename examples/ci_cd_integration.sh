#!/bin/bash
#
# CI/CD Integration Script for CyberIntel Aggregator
# 
# This script demonstrates how to integrate vulnerability scanning
# into your CI/CD pipeline with automated reporting and alerting.
#
# Usage: ./ci_cd_integration.sh [environment]
# Example: ./ci_cd_integration.sh production
#

set -e  # Exit on error

# Configuration
ENVIRONMENT=${1:-staging}
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
SCAN_DIR="scans_${ENVIRONMENT}_${TIMESTAMP}"
REPORT_FILE="report_${ENVIRONMENT}_${TIMESTAMP}.json"
HTML_REPORT="report_${ENVIRONMENT}_${TIMESTAMP}.html"

# Thresholds for CI/CD gates
MAX_CRITICAL=0
MAX_HIGH=5
MAX_KEV=0

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo "=================================================="
echo "CyberIntel Aggregator - CI/CD Integration"
echo "Environment: ${ENVIRONMENT}"
echo "Timestamp: ${TIMESTAMP}"
echo "=================================================="

# Create scan directory
mkdir -p ${SCAN_DIR}

# Step 1: Run Trivy on container images
echo -e "\n${YELLOW}[1/5] Running Trivy container scan...${NC}"
if command -v trivy &> /dev/null; then
    trivy image \
        --format json \
        --output ${SCAN_DIR}/trivy_image.json \
        myapp:${ENVIRONMENT} || echo "Trivy scan completed with findings"
    echo -e "${GREEN}✓ Trivy scan complete${NC}"
else
    echo -e "${RED}✗ Trivy not found, skipping${NC}"
fi

# Step 2: Run Trivy filesystem scan
echo -e "\n${YELLOW}[2/5] Running Trivy filesystem scan...${NC}"
if command -v trivy &> /dev/null; then
    trivy fs \
        --format json \
        --output ${SCAN_DIR}/trivy_fs.json \
        . || echo "Trivy filesystem scan completed with findings"
    echo -e "${GREEN}✓ Trivy filesystem scan complete${NC}"
else
    echo -e "${RED}✗ Trivy not found, skipping${NC}"
fi

# Step 3: Run Nuclei web application scan
echo -e "\n${YELLOW}[3/5] Running Nuclei web scan...${NC}"
if command -v nuclei &> /dev/null; then
    APP_URL="https://${ENVIRONMENT}.example.com"
    nuclei \
        -u ${APP_URL} \
        -severity critical,high,medium \
        -json \
        -output ${SCAN_DIR}/nuclei.json || echo "Nuclei scan completed with findings"
    echo -e "${GREEN}✓ Nuclei scan complete${NC}"
else
    echo -e "${RED}✗ Nuclei not found, skipping${NC}"
fi

# Step 4: Run Nmap network scan (if applicable)
echo -e "\n${YELLOW}[4/5] Running Nmap network scan...${NC}"
if command -v nmap &> /dev/null && [ "${ENVIRONMENT}" != "production" ]; then
    TARGET_HOST="${ENVIRONMENT}.example.com"
    nmap \
        -sV \
        --script vuln \
        -oX ${SCAN_DIR}/nmap.xml \
        ${TARGET_HOST} || echo "Nmap scan completed with findings"
    echo -e "${GREEN}✓ Nmap scan complete${NC}"
else
    echo -e "${YELLOW}⊘ Nmap scan skipped (not available or production environment)${NC}"
fi

# Step 5: Generate consolidated report
echo -e "\n${YELLOW}[5/5] Generating consolidated intelligence report...${NC}"
python main.py \
    --input-dir ${SCAN_DIR} \
    --output ${REPORT_FILE} \
    --format both

if [ $? -eq 0 ]; then
    echo -e "${GREEN}✓ Report generated successfully${NC}"
else
    echo -e "${RED}✗ Report generation failed${NC}"
    exit 1
fi

# Parse report for CI/CD gates
echo -e "\n=================================================="
echo "Report Analysis"
echo "=================================================="

CRITICAL_COUNT=$(jq '.critical_count' ${REPORT_FILE})
HIGH_COUNT=$(jq '.high_count' ${REPORT_FILE})
MEDIUM_COUNT=$(jq '.medium_count' ${REPORT_FILE})
KEV_COUNT=$(jq '.kev_vulnerabilities | length' ${REPORT_FILE})
TOTAL_COUNT=$(jq '.total_vulnerabilities' ${REPORT_FILE})

echo "Total Vulnerabilities: ${TOTAL_COUNT}"
echo "Critical: ${CRITICAL_COUNT}"
echo "High: ${HIGH_COUNT}"
echo "Medium: ${MEDIUM_COUNT}"
echo "KEV Vulnerabilities: ${KEV_COUNT}"

# Check thresholds
GATE_PASSED=true

if [ ${CRITICAL_COUNT} -gt ${MAX_CRITICAL} ]; then
    echo -e "${RED}✗ CRITICAL threshold exceeded (${CRITICAL_COUNT} > ${MAX_CRITICAL})${NC}"
    GATE_PASSED=false
fi

if [ ${HIGH_COUNT} -gt ${MAX_HIGH} ]; then
    echo -e "${RED}✗ HIGH threshold exceeded (${HIGH_COUNT} > ${MAX_HIGH})${NC}"
    GATE_PASSED=false
fi

if [ ${KEV_COUNT} -gt ${MAX_KEV} ]; then
    echo -e "${RED}✗ KEV threshold exceeded (${KEV_COUNT} > ${MAX_KEV})${NC}"
    GATE_PASSED=false
fi

# Display top critical vulnerabilities
echo -e "\n=================================================="
echo "Top Critical Vulnerabilities"
echo "=================================================="

jq -r '.top_critical_items[:5] | .[] | 
    "CVE: \(.cve_id // "N/A")\n" +
    "Title: \(.title)\n" +
    "Severity: \(.severity)\n" +
    "CVSS: \(.cvss_score // "N/A")\n" +
    "Risk Score: \(.risk_score // "N/A")\n" +
    "KEV: \(if .kev_status then "YES ⚠️" else "NO" end)\n" +
    "Exploit Available: \(if .exploit_available then "YES ⚠️" else "NO" end)\n" +
    "Asset: \(.affected_asset)\n" +
    "---"' ${REPORT_FILE}

# Upload reports to artifact storage
echo -e "\n=================================================="
echo "Uploading Reports"
echo "=================================================="

# Example: Upload to S3
if command -v aws &> /dev/null; then
    aws s3 cp ${REPORT_FILE} s3://security-reports/${ENVIRONMENT}/ || echo "S3 upload failed"
    aws s3 cp ${HTML_REPORT} s3://security-reports/${ENVIRONMENT}/ || echo "S3 upload failed"
    echo -e "${GREEN}✓ Reports uploaded to S3${NC}"
fi

# Example: Upload to artifact server
# curl -F "file=@${REPORT_FILE}" https://artifacts.example.com/upload

# Send notifications
echo -e "\n=================================================="
echo "Sending Notifications"
echo "=================================================="

# Slack notification
if [ ! -z "${SLACK_WEBHOOK_URL}" ]; then
    SLACK_MESSAGE=$(cat <<EOF
{
    "text": "Security Scan Complete - ${ENVIRONMENT}",
    "attachments": [
        {
            "color": "$([ ${GATE_PASSED} = true ] && echo 'good' || echo 'danger')",
            "fields": [
                {"title": "Environment", "value": "${ENVIRONMENT}", "short": true},
                {"title": "Total Vulnerabilities", "value": "${TOTAL_COUNT}", "short": true},
                {"title": "Critical", "value": "${CRITICAL_COUNT}", "short": true},
                {"title": "High", "value": "${HIGH_COUNT}", "short": true},
                {"title": "KEV", "value": "${KEV_COUNT}", "short": true},
                {"title": "Status", "value": "$([ ${GATE_PASSED} = true ] && echo 'PASSED ✓' || echo 'FAILED ✗')", "short": true}
            ]
        }
    ]
}
EOF
)
    curl -X POST -H 'Content-type: application/json' \
        --data "${SLACK_MESSAGE}" \
        ${SLACK_WEBHOOK_URL}
    echo -e "${GREEN}✓ Slack notification sent${NC}"
fi

# Email notification
if command -v mail &> /dev/null; then
    SUBJECT="Security Scan Report - ${ENVIRONMENT} - $([ ${GATE_PASSED} = true ] && echo 'PASSED' || echo 'FAILED')"
    cat ${REPORT_FILE} | mail -s "${SUBJECT}" security@example.com
    echo -e "${GREEN}✓ Email notification sent${NC}"
fi

# Jira ticket creation for critical findings
if [ ${CRITICAL_COUNT} -gt 0 ] && [ ! -z "${JIRA_API_TOKEN}" ]; then
    echo -e "\n${YELLOW}Creating Jira tickets for critical vulnerabilities...${NC}"
    
    # Extract critical CVEs
    CRITICAL_CVES=$(jq -r '.vulnerabilities[] | select(.severity == "CRITICAL") | .cve_id' ${REPORT_FILE})
    
    for CVE in ${CRITICAL_CVES}; do
        # Create Jira ticket (example)
        curl -X POST \
            -H "Authorization: Bearer ${JIRA_API_TOKEN}" \
            -H "Content-Type: application/json" \
            -d "{
                \"fields\": {
                    \"project\": {\"key\": \"SEC\"},
                    \"summary\": \"Critical Vulnerability: ${CVE}\",
                    \"description\": \"Critical vulnerability detected in ${ENVIRONMENT}\",
                    \"issuetype\": {\"name\": \"Bug\"},
                    \"priority\": {\"name\": \"Critical\"}
                }
            }" \
            https://jira.example.com/rest/api/2/issue/
    done
    echo -e "${GREEN}✓ Jira tickets created${NC}"
fi

# Cleanup old scans (keep last 30 days)
find . -name "scans_*" -type d -mtime +30 -exec rm -rf {} \; 2>/dev/null || true
find . -name "report_*" -type f -mtime +30 -delete 2>/dev/null || true

# Final result
echo -e "\n=================================================="
if [ ${GATE_PASSED} = true ]; then
    echo -e "${GREEN}✓ CI/CD GATE PASSED${NC}"
    echo "=================================================="
    exit 0
else
    echo -e "${RED}✗ CI/CD GATE FAILED${NC}"
    echo "=================================================="
    echo -e "${RED}Deployment blocked due to security findings${NC}"
    echo "Review the report and remediate critical vulnerabilities"
    exit 1
fi
