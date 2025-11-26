# Deployment Guide

## Overview

This guide covers deploying the CyberIntel Aggregator in various environments.

## Prerequisites

- Python 3.9 or higher
- pip package manager
- Internet access for threat intelligence APIs
- (Optional) API keys for NVD, OpenAI

## Local Development Deployment

### 1. Setup Environment

```bash
# Clone repository
git clone <repository-url>
cd cyberintel-aggregator

# Create virtual environment
python -m venv venv

# Activate virtual environment
# On Linux/Mac:
source venv/bin/activate
# On Windows:
venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Configure

```bash
# Copy config template
cp config.yaml config.local.yaml

# Edit configuration
nano config.local.yaml

# Set environment variables
export NVD_API_KEY="your-nvd-api-key"
export OPENAI_API_KEY="your-openai-key"
```

### 3. Test Installation

```bash
# Run test suite
python test_pipeline.py

# Should output:
# ✅ TEST PASSED - Pipeline executed successfully!
```

### 4. Run CLI

```bash
# Process scanner outputs
python main.py --input-dir ./scans --output report.json
```

### 5. Run API Server

```bash
# Development mode
python api.py

# Access at http://localhost:8000
# API docs at http://localhost:8000/docs
```

## Production Deployment

### Option 1: Systemd Service (Linux)

#### 1. Create Service User

```bash
sudo useradd -r -s /bin/false cyberintel
sudo mkdir -p /opt/cyberintel
sudo chown cyberintel:cyberintel /opt/cyberintel
```

#### 2. Install Application

```bash
# Copy application files
sudo cp -r . /opt/cyberintel/
cd /opt/cyberintel

# Install dependencies
sudo -u cyberintel python3 -m venv venv
sudo -u cyberintel venv/bin/pip install -r requirements.txt
```

#### 3. Create Systemd Service

```bash
sudo nano /etc/systemd/system/cyberintel.service
```

```ini
[Unit]
Description=CyberIntel Aggregator API
After=network.target

[Service]
Type=simple
User=cyberintel
Group=cyberintel
WorkingDirectory=/opt/cyberintel
Environment="PATH=/opt/cyberintel/venv/bin"
Environment="NVD_API_KEY=your-key-here"
Environment="OPENAI_API_KEY=your-key-here"
ExecStart=/opt/cyberintel/venv/bin/uvicorn api:app --host 0.0.0.0 --port 8000 --workers 4
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

#### 4. Start Service

```bash
sudo systemctl daemon-reload
sudo systemctl enable cyberintel
sudo systemctl start cyberintel
sudo systemctl status cyberintel
```

#### 5. Configure Nginx Reverse Proxy

```bash
sudo nano /etc/nginx/sites-available/cyberintel
```

```nginx
server {
    listen 80;
    server_name cyberintel.example.com;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        
        # Increase timeout for long-running scans
        proxy_read_timeout 300s;
        proxy_connect_timeout 75s;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/cyberintel /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl reload nginx
```

#### 6. Setup SSL with Let's Encrypt

```bash
sudo apt install certbot python3-certbot-nginx
sudo certbot --nginx -d cyberintel.example.com
```

### Option 2: Docker Deployment

#### 1. Create Dockerfile

```dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . .

# Create non-root user
RUN useradd -m -u 1000 cyberintel && \
    chown -R cyberintel:cyberintel /app
USER cyberintel

# Expose port
EXPOSE 8000

# Run application
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"]
```

#### 2. Create docker-compose.yml

```yaml
version: '3.8'

services:
  cyberintel:
    build: .
    ports:
      - "8000:8000"
    environment:
      - NVD_API_KEY=${NVD_API_KEY}
      - OPENAI_API_KEY=${OPENAI_API_KEY}
    volumes:
      - ./scans:/app/scans
      - ./reports:/app/reports
      - ./config.yaml:/app/config.yaml:ro
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8000/"]
      interval: 30s
      timeout: 10s
      retries: 3
```

#### 3. Build and Run

```bash
# Build image
docker-compose build

# Start service
docker-compose up -d

# View logs
docker-compose logs -f

# Stop service
docker-compose down
```

### Option 3: Kubernetes Deployment

#### 1. Create ConfigMap

```yaml
# configmap.yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: cyberintel-config
data:
  config.yaml: |
    threat_intelligence:
      nvd:
        enabled: true
      epss:
        enabled: true
      kev:
        enabled: true
    llm:
      provider: "openai"
      model: "gpt-4"
    output:
      format: "json"
```

#### 2. Create Secret

```yaml
# secret.yaml
apiVersion: v1
kind: Secret
metadata:
  name: cyberintel-secrets
type: Opaque
stringData:
  nvd-api-key: "your-nvd-key"
  openai-api-key: "your-openai-key"
```

#### 3. Create Deployment

```yaml
# deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cyberintel
spec:
  replicas: 3
  selector:
    matchLabels:
      app: cyberintel
  template:
    metadata:
      labels:
        app: cyberintel
    spec:
      containers:
      - name: cyberintel
        image: cyberintel:latest
        ports:
        - containerPort: 8000
        env:
        - name: NVD_API_KEY
          valueFrom:
            secretKeyRef:
              name: cyberintel-secrets
              key: nvd-api-key
        - name: OPENAI_API_KEY
          valueFrom:
            secretKeyRef:
              name: cyberintel-secrets
              key: openai-api-key
        volumeMounts:
        - name: config
          mountPath: /app/config.yaml
          subPath: config.yaml
        resources:
          requests:
            memory: "512Mi"
            cpu: "500m"
          limits:
            memory: "2Gi"
            cpu: "2000m"
        livenessProbe:
          httpGet:
            path: /
            port: 8000
          initialDelaySeconds: 30
          periodSeconds: 10
        readinessProbe:
          httpGet:
            path: /
            port: 8000
          initialDelaySeconds: 5
          periodSeconds: 5
      volumes:
      - name: config
        configMap:
          name: cyberintel-config
```

#### 4. Create Service

```yaml
# service.yaml
apiVersion: v1
kind: Service
metadata:
  name: cyberintel
spec:
  selector:
    app: cyberintel
  ports:
  - protocol: TCP
    port: 80
    targetPort: 8000
  type: LoadBalancer
```

#### 5. Deploy

```bash
kubectl apply -f configmap.yaml
kubectl apply -f secret.yaml
kubectl apply -f deployment.yaml
kubectl apply -f service.yaml

# Check status
kubectl get pods
kubectl get svc
kubectl logs -f deployment/cyberintel
```

## Scheduled Scanning

### Cron Job (Linux)

```bash
# Edit crontab
crontab -e

# Add weekly scan (every Monday at 2 AM)
0 2 * * 1 /opt/cyberintel/scripts/weekly_scan.sh
```

```bash
#!/bin/bash
# /opt/cyberintel/scripts/weekly_scan.sh

DATE=$(date +%Y%m%d)
SCAN_DIR="/opt/cyberintel/scans_${DATE}"
REPORT="/opt/cyberintel/reports/report_${DATE}.json"

mkdir -p ${SCAN_DIR}

# Run scanners
trivy image -f json -o ${SCAN_DIR}/trivy.json myapp:latest
nmap -sV --script vuln -oX ${SCAN_DIR}/nmap.xml production.example.com
nuclei -u https://app.example.com -json -o ${SCAN_DIR}/nuclei.json

# Generate report
cd /opt/cyberintel
source venv/bin/activate
python main.py --input-dir ${SCAN_DIR} --output ${REPORT} --format both

# Email report
mail -s "Weekly Security Report ${DATE}" security@example.com < ${REPORT}

# Cleanup old scans (keep last 30 days)
find /opt/cyberintel/scans_* -mtime +30 -exec rm -rf {} \;
```

### Kubernetes CronJob

```yaml
# cronjob.yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: cyberintel-scan
spec:
  schedule: "0 2 * * 1"  # Every Monday at 2 AM
  jobTemplate:
    spec:
      template:
        spec:
          containers:
          - name: scanner
            image: cyberintel:latest
            command:
            - /bin/bash
            - -c
            - |
              # Run scanners
              trivy image -f json -o /scans/trivy.json myapp:latest
              
              # Generate report
              python main.py --input-dir /scans --output /reports/report.json
          restartPolicy: OnFailure
          volumes:
          - name: scans
            emptyDir: {}
          - name: reports
            persistentVolumeClaim:
              claimName: cyberintel-reports
```

## Monitoring and Logging

### Application Logging

```python
# Add to main.py or api.py
import logging

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/var/log/cyberintel/app.log'),
        logging.StreamHandler()
    ]
)
```

### Prometheus Metrics

```python
# Add to api.py
from prometheus_client import Counter, Histogram, generate_latest

scan_counter = Counter('cyberintel_scans_total', 'Total scans processed')
scan_duration = Histogram('cyberintel_scan_duration_seconds', 'Scan duration')

@app.get("/metrics")
async def metrics():
    return Response(generate_latest(), media_type="text/plain")
```

### Health Checks

```bash
# Check API health
curl http://localhost:8000/

# Check specific job
curl http://localhost:8000/api/v1/scan/{job_id}/status
```

## Backup and Recovery

### Backup Strategy

```bash
#!/bin/bash
# backup.sh

BACKUP_DIR="/backup/cyberintel"
DATE=$(date +%Y%m%d_%H%M%S)

# Backup reports
tar -czf ${BACKUP_DIR}/reports_${DATE}.tar.gz /opt/cyberintel/reports/

# Backup configuration
cp /opt/cyberintel/config.yaml ${BACKUP_DIR}/config_${DATE}.yaml

# Backup database (if using one)
# pg_dump cyberintel > ${BACKUP_DIR}/db_${DATE}.sql

# Cleanup old backups (keep last 90 days)
find ${BACKUP_DIR} -mtime +90 -delete
```

### Recovery

```bash
# Restore reports
tar -xzf reports_20240115_020000.tar.gz -C /

# Restore configuration
cp config_20240115_020000.yaml /opt/cyberintel/config.yaml

# Restart service
sudo systemctl restart cyberintel
```

## Performance Tuning

### API Workers

```bash
# Adjust based on CPU cores
uvicorn api:app --workers $(nproc)

# Or in systemd service
ExecStart=/opt/cyberintel/venv/bin/uvicorn api:app --workers 8
```

### Caching

```python
# Increase cache TTL in enrichment.py
self.cache_ttl = timedelta(hours=48)  # Default: 24 hours
```

### Rate Limiting

```python
# Add to api.py
from slowapi import Limiter
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter

@app.post("/api/v1/scan/upload")
@limiter.limit("10/minute")
async def upload_scan_files(...):
    ...
```

## Security Hardening

### 1. API Authentication

```python
# Add to api.py
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

security = HTTPBearer()

@app.post("/api/v1/scan/upload")
async def upload_scan_files(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    ...
):
    # Verify token
    if credentials.credentials != os.getenv("API_TOKEN"):
        raise HTTPException(status_code=401, detail="Invalid token")
    ...
```

### 2. HTTPS Only

```nginx
# Nginx config
server {
    listen 80;
    server_name cyberintel.example.com;
    return 301 https://$server_name$request_uri;
}

server {
    listen 443 ssl http2;
    server_name cyberintel.example.com;
    
    ssl_certificate /etc/letsencrypt/live/cyberintel.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/cyberintel.example.com/privkey.pem;
    
    # Strong SSL configuration
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    
    location / {
        proxy_pass http://127.0.0.1:8000;
    }
}
```

### 3. Firewall Rules

```bash
# Allow only necessary ports
sudo ufw allow 22/tcp   # SSH
sudo ufw allow 80/tcp   # HTTP
sudo ufw allow 443/tcp  # HTTPS
sudo ufw enable
```

### 4. Secrets Management

```bash
# Use environment variables, not config files
export NVD_API_KEY=$(vault kv get -field=key secret/cyberintel/nvd)
export OPENAI_API_KEY=$(vault kv get -field=key secret/cyberintel/openai)
```

## Troubleshooting

### Check Logs

```bash
# Systemd service
sudo journalctl -u cyberintel -f

# Docker
docker-compose logs -f

# Kubernetes
kubectl logs -f deployment/cyberintel
```

### Common Issues

**Issue**: API not responding
```bash
# Check if service is running
sudo systemctl status cyberintel

# Check port binding
sudo netstat -tlnp | grep 8000

# Check firewall
sudo ufw status
```

**Issue**: High memory usage
```bash
# Reduce workers
uvicorn api:app --workers 2

# Increase system resources
# Edit deployment.yaml or docker-compose.yml
```

**Issue**: Rate limiting from NVD
```bash
# Get API key from https://nvd.nist.gov/developers/request-an-api-key
# Add to environment
export NVD_API_KEY="your-key"
```

## Maintenance

### Regular Tasks

- **Daily**: Check logs for errors
- **Weekly**: Review generated reports
- **Monthly**: Update dependencies
- **Quarterly**: Security audit

### Updates

```bash
# Pull latest code
cd /opt/cyberintel
git pull

# Update dependencies
source venv/bin/activate
pip install -r requirements.txt --upgrade

# Restart service
sudo systemctl restart cyberintel
```

## Support

For deployment issues:
- Check logs first
- Review ARCHITECTURE.md
- Consult USAGE_GUIDE.md
- Open GitHub issue with logs and configuration
