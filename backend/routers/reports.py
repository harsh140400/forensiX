"""
ForensiX - Reports Router
PDF report generation, management and download
"""
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from datetime import datetime
import os, json, logging

from database import get_db
from models.case import Case
from models.evidence import Evidence
from models.analysis import AnalysisResult
from models.report import Report, AuditLog
from schemas import ReportCreate, ReportResponse
from core.security import get_current_user
from services.report_service import report_service

router = APIRouter(prefix="/reports", tags=["Reports"])
security = HTTPBearer(auto_error=False)
logger = logging.getLogger(__name__)


@router.post("/generate/{case_id}", response_model=ReportResponse)
async def generate_report(
    case_id: int,
    report_config: ReportCreate,
    background_tasks: BackgroundTasks,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Generate a PDF forensic report for a case."""
    current_user = get_current_user(credentials, db)

    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    evidence_list = db.query(Evidence).filter(Evidence.case_id == case_id).all()
    analysis_results = db.query(AnalysisResult).filter(AnalysisResult.case_id == case_id).all()

    # Create report record
    report = Report(
        case_id=case_id,
        author_id=current_user.id,
        title=report_config.title or f"Forensic Report - {case.case_number}",
        report_type=report_config.report_type,
        classification=report_config.classification,
        executive_summary=report_config.executive_summary,
        methodology=report_config.methodology,
        conclusions=report_config.conclusions,
        recommendations=report_config.recommendations,
        is_published=False,
        is_finalized=False,
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    # Generate PDF in background
    async def generate_pdf_task(report_id: int):
        rpt = db.query(Report).filter(Report.id == report_id).first()
        if not rpt:
            return
        try:
            config = {
                "title": rpt.title,
                "classification": rpt.classification,
                "executive_summary": rpt.executive_summary,
                "methodology": rpt.methodology,
                "conclusions": rpt.conclusions,
                "recommendations": rpt.recommendations,
            }
            file_path = report_service.generate_report(
                case=case,
                evidence_list=evidence_list,
                analysis_results=analysis_results,
                report_config=config,
                author=current_user,
            )
            file_size = os.path.getsize(file_path)
            rpt.file_path = file_path
            rpt.file_size = file_size
            rpt.file_format = "pdf" if file_path.endswith(".pdf") else "txt"
            rpt.is_finalized = True
            rpt.published_at = datetime.utcnow()
            db.commit()
            logger.info(f"Report {report_id} generated: {file_path}")
        except Exception as e:
            logger.error(f"Report generation failed for {report_id}: {e}")

    background_tasks.add_task(generate_pdf_task, report.id)

    # Audit log
    log = AuditLog(
        user_id=current_user.id,
        action="report_generate",
        resource_type="report",
        resource_id=report.id,
        case_id=case_id,
        description=f"Report generation initiated: {report.title}",
    )
    db.add(log)
    db.commit()

    return ReportResponse.model_validate(report)


@router.get("/case/{case_id}", response_model=list)
async def list_case_reports(
    case_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """List all reports for a case."""
    current_user = get_current_user(credentials, db)

    reports = db.query(Report).filter(Report.case_id == case_id).all()
    return [ReportResponse.model_validate(r) for r in reports]


@router.get("/{report_id}", response_model=ReportResponse)
async def get_report(
    report_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Get a specific report."""
    current_user = get_current_user(credentials, db)

    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    return ReportResponse.model_validate(report)


@router.get("/{report_id}/download")
async def download_report(
    report_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Download the PDF report file."""
    current_user = get_current_user(credentials, db)

    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    if not report.file_path or not os.path.exists(report.file_path):
        raise HTTPException(status_code=404, detail="Report file not yet generated or missing")

    # Audit log
    log = AuditLog(
        user_id=current_user.id,
        action="report_download",
        resource_type="report",
        resource_id=report_id,
        description=f"Report downloaded: {report.title}",
    )
    db.add(log)
    db.commit()

    filename = os.path.basename(report.file_path)
    return FileResponse(
        path=report.file_path,
        filename=filename,
        media_type="application/pdf" if filename.endswith(".pdf") else "text/plain",
    )


@router.delete("/{report_id}")
async def delete_report(
    report_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Delete a report."""
    current_user = get_current_user(credentials, db)

    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    if current_user.role != "admin" and report.author_id != current_user.id:
        raise HTTPException(status_code=403, detail="Access denied")

    if report.file_path and os.path.exists(report.file_path):
        os.remove(report.file_path)

    db.delete(report)
    db.commit()

    return {"message": "Report deleted"}


@router.get("/")
async def list_all_reports(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """List all reports (admin: all, others: own)."""
    current_user = get_current_user(credentials, db)

    query = db.query(Report)
    if current_user.role != "admin":
        query = query.filter(Report.author_id == current_user.id)

    reports = query.order_by(Report.created_at.desc()).limit(50).all()
    return [ReportResponse.model_validate(r) for r in reports]
