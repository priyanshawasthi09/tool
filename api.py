"""
FastAPI REST API for CyberIntel Aggregator
"""
from fastapi import FastAPI, UploadFile, File, HTTPException, BackgroundTasks
from fastapi.responses import JSONResponse, FileResponse
from typing import List, Optional
import tempfile
import os
import json
from pathlib import Path
import uuid

from pipeline import CyberIntelPipeline
from schema import ConsolidatedReport

app = FastAPI(
    title="CyberIntel Aggregator API",
    description="Vulnerability Intelligence Aggregation and Analysis",
    version="2.0.0"
)

# Store for async job results
job_store = {}


@app.get("/")
async def root():
    """API health check"""
    return {
        "service": "CyberIntel Aggregator",
        "version": "2.0.0",
        "status": "operational"
    }


@app.post("/api/v1/scan/upload")
async def upload_scan_files(
    files: List[UploadFile] = File(...),
    background_tasks: BackgroundTasks = None
):
    """
    Upload scanner output files for processing
    
    Accepts multiple files from various scanners (Trivy, OpenVAS, Nmap, Nuclei)
    """
    
    job_id = str(uuid.uuid4())
    
    # Create temporary directory for uploads
    temp_dir = tempfile.mkdtemp(prefix=f"cyberintel_{job_id}_")
    
    try:
        # Save uploaded files
        for file in files:
            file_path = Path(temp_dir) / file.filename
            with open(file_path, 'wb') as f:
                content = await file.read()
                f.write(content)
        
        # Process in background
        if background_tasks:
            background_tasks.add_task(
                process_scan_job,
                job_id,
                temp_dir
            )
            
            return {
                "job_id": job_id,
                "status": "processing",
                "message": f"Processing {len(files)} files",
                "files": [f.filename for f in files]
            }
        else:
            # Synchronous processing
            result = process_scan_job(job_id, temp_dir)
            return result
            
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/scan/{job_id}/status")
async def get_job_status(job_id: str):
    """Get status of a scan processing job"""
    
    if job_id not in job_store:
        raise HTTPException(status_code=404, detail="Job not found")
    
    return job_store[job_id]


@app.get("/api/v1/scan/{job_id}/report")
async def get_job_report(job_id: str, format: str = "json"):
    """Get the report for a completed job"""
    
    if job_id not in job_store:
        raise HTTPException(status_code=404, detail="Job not found")
    
    job = job_store[job_id]
    
    if job['status'] != 'completed':
        raise HTTPException(status_code=400, detail="Job not completed")
    
    report_path = job.get('report_path')
    
    if not report_path or not os.path.exists(report_path):
        raise HTTPException(status_code=404, detail="Report not found")
    
    if format == "json":
        return FileResponse(
            report_path,
            media_type="application/json",
            filename=f"report_{job_id}.json"
        )
    elif format == "html":
        html_path = report_path.replace('.json', '.html')
        if os.path.exists(html_path):
            return FileResponse(
                html_path,
                media_type="text/html",
                filename=f"report_{job_id}.html"
            )
        else:
            raise HTTPException(status_code=404, detail="HTML report not available")
    else:
        raise HTTPException(status_code=400, detail="Invalid format")


@app.post("/api/v1/parse")
async def parse_single_file(
    file: UploadFile = File(...),
    scanner_type: str = "auto"
):
    """
    Parse a single scanner output file
    
    Args:
        file: Scanner output file
        scanner_type: Scanner type (trivy, openvas, nmap, nuclei, or auto)
    """
    
    try:
        # Save to temp file
        with tempfile.NamedTemporaryFile(delete=False, suffix=Path(file.filename).suffix) as tmp:
            content = await file.read()
            tmp.write(content)
            tmp_path = tmp.name
        
        # Initialize pipeline
        pipeline = CyberIntelPipeline()
        
        # Detect scanner type if auto
        if scanner_type == "auto":
            scanner_type = pipeline._detect_scanner_type(Path(tmp_path))
            if not scanner_type:
                raise HTTPException(status_code=400, detail="Could not detect scanner type")
        
        # Parse file
        vulnerabilities = pipeline.process_single_file(tmp_path, scanner_type)
        
        # Clean up
        os.unlink(tmp_path)
        
        return {
            "scanner_type": scanner_type,
            "vulnerabilities_found": len(vulnerabilities),
            "vulnerabilities": [v.model_dump() for v in vulnerabilities]
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/scanners")
async def list_supported_scanners():
    """List supported scanner types"""
    return {
        "scanners": [
            {
                "name": "Trivy",
                "type": "trivy",
                "formats": ["json"],
                "description": "Container and filesystem vulnerability scanner"
            },
            {
                "name": "OpenVAS",
                "type": "openvas",
                "formats": ["xml", "json"],
                "description": "Network vulnerability scanner"
            },
            {
                "name": "Nmap",
                "type": "nmap",
                "formats": ["xml"],
                "description": "Network scanner with NSE vulnerability scripts"
            },
            {
                "name": "Nuclei",
                "type": "nuclei",
                "formats": ["json", "jsonl"],
                "description": "Fast vulnerability scanner based on templates"
            }
        ]
    }


def process_scan_job(job_id: str, input_dir: str) -> dict:
    """Process a scan job"""
    
    job_store[job_id] = {
        "job_id": job_id,
        "status": "processing",
        "progress": 0
    }
    
    try:
        # Initialize pipeline
        pipeline = CyberIntelPipeline()
        
        # Output path
        output_path = f"/tmp/report_{job_id}.json"
        
        # Run pipeline
        report = pipeline.run(input_dir, output_path)
        
        # Update job status
        job_store[job_id] = {
            "job_id": job_id,
            "status": "completed",
            "progress": 100,
            "report_path": output_path,
            "summary": {
                "total_vulnerabilities": report.total_vulnerabilities,
                "critical": report.critical_count,
                "high": report.high_count,
                "medium": report.medium_count,
                "low": report.low_count,
                "kev_count": len(report.kev_vulnerabilities),
                "attack_paths": len(report.attack_paths)
            }
        }
        
        return job_store[job_id]
        
    except Exception as e:
        job_store[job_id] = {
            "job_id": job_id,
            "status": "failed",
            "error": str(e)
        }
        return job_store[job_id]


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
