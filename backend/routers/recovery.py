"""
ForensiX - Recovery Router
File carving, disk image analysis, timeline reconstruction
"""
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
import os, json, logging

from database import get_db
from models.evidence import Evidence, EvidenceType
from models.case import Case
from models.analysis import AnalysisResult, AnalysisType, AnalysisStatus
from core.security import get_current_user
from services.recovery_service import recovery_service

router = APIRouter(prefix="/recovery", tags=["File Recovery"])
security = HTTPBearer(auto_error=False)
logger = logging.getLogger(__name__)


@router.post("/carve/{evidence_id}")
async def carve_files(
    evidence_id: int,
    background_tasks: BackgroundTasks,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Start file carving on a disk image evidence."""
    current_user = get_current_user(credentials, db)

    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    if not os.path.exists(evidence.file_path):
        raise HTTPException(status_code=400, detail="Evidence file not found on disk")

    # Create analysis record
    analysis = AnalysisResult(
        evidence_id=evidence_id,
        case_id=evidence.case_id,
        analysis_type=AnalysisType.FILE_CARVING,
        analysis_name="Signature-Based File Carving",
        status=AnalysisStatus.PENDING,
        tool_name="ForensiX File Carver",
        tool_version="1.0.0",
        performed_by_id=current_user.id,
    )
    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    async def do_carving(analysis_id: int, file_path: str, case_id: int):
        a = db.query(AnalysisResult).filter(AnalysisResult.id == analysis_id).first()
        if not a:
            return
        from datetime import datetime
        a.status = AnalysisStatus.RUNNING
        a.started_at = datetime.utcnow()
        db.commit()
        try:
            result = recovery_service.carve_files(file_path, case_id)
            a.result_data = json.dumps(result, default=str)
            a.result_summary = (
                f"File carving complete: {result.get('recovered_count', 0)} files recovered, "
                f"{result.get('total_size_recovered_human', '0 B')} total"
            )
            a.status = AnalysisStatus.COMPLETED
            a.completed_at = datetime.utcnow()
            a.progress = 100
            if result.get("recovered_count", 0) > 0:
                a.findings = json.dumps([
                    f"Recovered {c} {ext} file(s)"
                    for ext, c in result.get("type_summary", {}).items()
                ])
        except Exception as e:
            a.status = AnalysisStatus.FAILED
            a.error_message = str(e)
            a.completed_at = datetime.utcnow()
        db.commit()

    background_tasks.add_task(do_carving, analysis.id, evidence.file_path, evidence.case_id)

    return {
        "message": "File carving started",
        "analysis_id": analysis.id,
        "evidence_id": evidence_id,
        "status": "queued",
    }


@router.post("/filesystem/{evidence_id}")
async def analyze_filesystem(
    evidence_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Analyze filesystem structure of a disk image."""
    current_user = get_current_user(credentials, db)

    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    if not os.path.exists(evidence.file_path):
        raise HTTPException(status_code=400, detail="Evidence file not found")

    result = recovery_service.analyze_filesystem(evidence.file_path)
    return {"evidence_id": evidence_id, "filesystem_analysis": result}


@router.post("/timeline/{evidence_id}")
async def reconstruct_timeline(
    evidence_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Reconstruct file system timeline from a disk image."""
    current_user = get_current_user(credentials, db)

    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    if not os.path.exists(evidence.file_path):
        raise HTTPException(status_code=400, detail="Evidence file not found")

    result = recovery_service.reconstruct_timeline(evidence.file_path, evidence.case_id)
    return {"evidence_id": evidence_id, "timeline": result}


@router.get("/results/{evidence_id}")
async def get_recovery_results(
    evidence_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Get file recovery results for evidence."""
    current_user = get_current_user(credentials, db)

    analyses = (
        db.query(AnalysisResult)
        .filter(
            AnalysisResult.evidence_id == evidence_id,
            AnalysisResult.analysis_type.in_([
                AnalysisType.FILE_CARVING, AnalysisType.FILE_RECOVERY, AnalysisType.TIMELINE
            ])
        )
        .all()
    )

    return {
        "evidence_id": evidence_id,
        "recovery_analyses": [
            {
                "id": a.id,
                "type": a.analysis_type,
                "status": a.status,
                "summary": a.result_summary,
                "data": json.loads(a.result_data) if a.result_data else None,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in analyses
        ]
    }
