from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, BackgroundTasks, status
from sqlalchemy.orm import Session
from typing import List, Optional
import uuid
import os
import shutil

from app.database.database import get_db
from app.database.models import Contract, Analysis, Vulnerability, Feedback
from app.models.vulnerability import VulnerabilityReport, AnalysisSummary
from app.core.parser import VulnerabilityDetector
from app.agents.coordinator import EnsembleCoordinator

router = APIRouter()

# Create upload directory if it doesn't exist
UPLOAD_DIR = os.path.join(os.getcwd(), "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# Initialize vulnerability detector
detector = VulnerabilityDetector()

# Initialize ensemble coordinator
coordinator = EnsembleCoordinator()

@router.post("/analyze", status_code=status.HTTP_202_ACCEPTED)
async def analyze_contract(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    """
    Upload and analyze a smart contract for vulnerabilities.
    Returns an analysis ID that can be used to check the status and results.
    """
    # Generate unique ID for this analysis
    analysis_id = str(uuid.uuid4())
    
    # Save the uploaded file
    file_path = os.path.join(UPLOAD_DIR, f"{analysis_id}_{file.filename}")
    with open(file_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)
    
    # Read contract content
    with open(file_path, "r", encoding="utf-8") as f:
        contract_content = f.read()
    
    # Create contract record
    contract = Contract(
        name=file.filename,
        content=contract_content,
        hash=analysis_id  # Using analysis_id as a simple hash for now
    )
    db.add(contract)
    db.commit()
    db.refresh(contract)
    
    # Create analysis record
    analysis = Analysis(
        analysis_id=analysis_id,
        contract_id=contract.id,
        status="pending"
    )
    db.add(analysis)
    db.commit()
    
    # Schedule background analysis task
    background_tasks.add_task(
        run_analysis,
        file_path=file_path,
        analysis_id=analysis_id,
        db=db
    )
    
    return {"analysis_id": analysis_id, "status": "pending"}

@router.get("/analysis/{analysis_id}/status")
async def get_analysis_status(analysis_id: str, db: Session = Depends(get_db)):
    """
    Check the status of a contract analysis.
    """
    analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    
    return {
        "analysis_id": analysis_id,
        "status": analysis.status,
        "started_at": analysis.started_at,
        "completed_at": analysis.completed_at
    }

@router.get("/analysis/{analysis_id}/results")
async def get_analysis_results(analysis_id: str, db: Session = Depends(get_db)):
    """
    Get the results of a completed contract analysis.
    """
    analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    
    if analysis.status != "completed":
        raise HTTPException(status_code=400, detail=f"Analysis is not completed yet. Current status: {analysis.status}")
    
    # Get contract
    contract = db.query(Contract).filter(Contract.id == analysis.contract_id).first()
    
    # Get vulnerabilities
    vulnerabilities = db.query(Vulnerability).filter(Vulnerability.analysis_id == analysis.id).all()
    
    # Create summary
    summary = AnalysisSummary(
        total_vulnerabilities=analysis.total_vulnerabilities,
        high_severity=analysis.high_severity,
        medium_severity=analysis.medium_severity,
        low_severity=analysis.low_severity
    )
    
    # Create report
    report = VulnerabilityReport(
        analysis_id=analysis_id,
        contract_name=contract.name,
        vulnerabilities=vulnerabilities,
        analysis_summary=summary,
        agent_explanations={}  # Would be populated from agent_results table in a full implementation
    )
    
    return report

@router.post("/analysis/{analysis_id}/feedback")
async def submit_feedback(
    analysis_id: str,
    rating: int,
    comment: Optional[str] = None,
    vulnerability_id: Optional[int] = None,
    is_false_positive: Optional[bool] = False,
    db: Session = Depends(get_db)
):
    """
    Submit feedback on analysis results.
    """
    analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    
    # Create feedback record
    feedback = Feedback(
        analysis_id=analysis.id,
        vulnerability_id=vulnerability_id,
        rating=rating,
        comment=comment,
        is_false_positive=is_false_positive
    )
    db.add(feedback)
    db.commit()
    
    return {"status": "success", "message": "Feedback submitted successfully"}

async def run_analysis(file_path: str, analysis_id: str, db: Session):
    """
    Run the vulnerability analysis in the background.
    """
    try:
        # Update analysis status to running
        analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).first()
        analysis.status = "running"
        db.commit()
        
        # Run the analysis using the ensemble coordinator
        report = await coordinator.analyze_contract(file_path, analysis_id)
        
        # Update analysis with results
        analysis.status = "completed"
        analysis.completed_at = report.timestamp
        analysis.total_vulnerabilities = report.analysis_summary.total_vulnerabilities
        analysis.high_severity = report.analysis_summary.high_severity
        analysis.medium_severity = report.analysis_summary.medium_severity
        analysis.low_severity = report.analysis_summary.low_severity
        db.commit()
        
        # Save vulnerabilities to database
        for vuln in report.vulnerabilities:
            vulnerability = Vulnerability(
                analysis_id=analysis.id,
                type=vuln.type,
                severity=vuln.severity,
                line_numbers=vuln.line_numbers,
                description=vuln.description,
                recommendation=vuln.recommendation,
                confidence=vuln.confidence
            )
            db.add(vulnerability)
        
        db.commit()
        
    except Exception as e:
        # Update analysis status to failed
        analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).first()
        analysis.status = "failed"
        db.commit()
        
        # Log the error
        print(f"Error analyzing contract {analysis_id}: {str(e)}")