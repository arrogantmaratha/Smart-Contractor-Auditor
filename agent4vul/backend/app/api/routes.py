from fastapi import APIRouter, UploadFile, File, HTTPException, Depends, BackgroundTasks
from fastapi.responses import JSONResponse
from typing import List, Dict, Any, Optional
from app.core.config import settings
from app.agents.coordinator import EnsembleCoordinator
from app.models.vulnerability import VulnerabilityReport, VulnerabilityType
from app.ml.integration import ml_integration
import tempfile
import os
import uuid

router = APIRouter()

@router.post("/analyze", response_model=Dict[str, Any])
async def analyze_contract(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    config: Optional[Dict[str, Any]] = None
):
    """
    Analyze a smart contract for vulnerabilities using the Agent4Vul framework.
    """
    # Generate a unique analysis ID
    analysis_id = str(uuid.uuid4())
    
    # Save uploaded file to temp location
    temp_dir = tempfile.mkdtemp()
    file_path = os.path.join(temp_dir, file.filename)
    
    with open(file_path, "wb") as f:
        content = await file.read()
        f.write(content)
    
    # Initialize the ensemble coordinator with default or custom config
    coordinator = EnsembleCoordinator(config or {})
    
    # Start analysis in background with ML integration
    background_tasks.add_task(
        coordinator.analyze_contract,
        file_path=file_path,
        analysis_id=analysis_id,
        ml_enabled=True
    )
    
    return {
        "message": "Analysis started",
        "analysis_id": analysis_id,
        "status": "processing"
    }

@router.get("/status/{analysis_id}", response_model=Dict[str, Any])
async def get_analysis_status(analysis_id: str):
    """
    Get the status of an ongoing or completed analysis.
    """
    # In a real implementation, this would check a database or cache
    # For now, we'll return a mock response
    return {
        "analysis_id": analysis_id,
        "status": "completed",  # or "processing", "failed"
        "progress": 100,
        "started_at": "2023-11-01T12:00:00Z",
        "completed_at": "2023-11-01T12:05:30Z"
    }

@router.get("/results/{analysis_id}", response_model=VulnerabilityReport)
async def get_analysis_results(analysis_id: str):
    """
    Get the results of a completed analysis.
    """
    # In a real implementation, this would fetch results from a database
    # For now, we'll return a mock response
    return {
        "analysis_id": analysis_id,
        "contract_name": "ExampleContract.sol",
        "vulnerabilities": [
            {
                "type": VulnerabilityType.SIGNATURE_REPLAY,
                "severity": "high",
                "line_numbers": [45, 67],
                "description": "Signature replay vulnerability detected",
                "recommendation": "Implement nonce-based protection",
                "confidence": 0.92
            }
        ],
        "analysis_summary": {
            "total_vulnerabilities": 1,
            "high_severity": 1,
            "medium_severity": 0,
            "low_severity": 0
        },
        "agent_explanations": {
            "commentator": "Contract lacks nonce tracking for signatures",
            "vectorizer": "Signature handling pattern matches known vulnerabilities",
            "cfg_extractor": "Control flow allows multiple paths to signature verification"
        }
    }

@router.post("/feedback/{analysis_id}", response_model=Dict[str, Any])
async def submit_feedback(analysis_id: str, feedback: Dict[str, Any]):
    """
    Submit feedback on analysis results to improve the system.
    """
    return {
        "message": "Feedback received",
        "analysis_id": analysis_id
    }