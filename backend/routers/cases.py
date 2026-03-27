"""
ForensiX - Cases Router
Full CRUD for forensic case management
"""
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from typing import Optional
from datetime import datetime
import uuid
import logging

from database import get_db
from models.case import Case, CaseStatus, CasePriority
from models.evidence import Evidence
from models.analysis import AnalysisResult
from models.report import AuditLog
from schemas import CaseCreate, CaseUpdate, CaseResponse, CaseListResponse
from core.security import get_current_user

router = APIRouter(prefix="/cases", tags=["Cases"])
security = HTTPBearer(auto_error=False)
logger = logging.getLogger(__name__)


def generate_case_number() -> str:
    """Generate unique case number: FX-YYYY-XXXXXX"""
    year = datetime.now().year
    unique = str(uuid.uuid4())[:6].upper()
    return f"FX-{year}-{unique}"


def _log(db: Session, user_id: int, action: str, case_id: int, desc: str):
    log = AuditLog(user_id=user_id, action=action, resource_type="case",
                   resource_id=case_id, case_id=case_id, description=desc, extra_data=None)
    db.add(log)
    db.commit()


@router.get("/", response_model=CaseListResponse)
async def list_cases(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = None,
    priority: Optional[str] = None,
    search: Optional[str] = None,
    sort_by: str = Query("created_at"),
    sort_order: str = Query("desc"),
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """List all cases with filtering and pagination."""
    current_user = get_current_user(credentials, db)

    query = db.query(Case)

    # Non-admin users see only their cases
    if current_user.role not in ["admin", "investigator"]:
        query = query.filter(Case.investigator_id == current_user.id)

    if status:
        query = query.filter(Case.status == status)
    if priority:
        query = query.filter(Case.priority == priority)
    if search:
        search_term = f"%{search}%"
        query = query.filter(
            (Case.title.ilike(search_term)) |
            (Case.case_number.ilike(search_term)) |
            (Case.description.ilike(search_term))
        )

    # Sorting
    sort_col = getattr(Case, sort_by, Case.created_at)
    if sort_order == "asc":
        query = query.order_by(sort_col.asc())
    else:
        query = query.order_by(sort_col.desc())

    total = query.count()
    offset = (page - 1) * page_size
    cases = query.offset(offset).limit(page_size).all()

    # Add evidence count to each case
    case_responses = []
    for case in cases:
        ev_count = db.query(func.count(Evidence.id)).filter(Evidence.case_id == case.id).scalar()
        case_dict = {
            **case.__dict__,
            "evidence_count": ev_count,
        }
        case_responses.append(CaseResponse.model_validate(case_dict))

    return CaseListResponse(
        cases=case_responses,
        total=total,
        page=page,
        page_size=page_size,
        pages=max(1, (total + page_size - 1) // page_size),
    )


@router.post("/", response_model=CaseResponse, status_code=status.HTTP_201_CREATED)
async def create_case(
    case_data: CaseCreate,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Create a new forensic case."""
    current_user = get_current_user(credentials, db)

    case = Case(
        case_number=generate_case_number(),
        title=case_data.title,
        description=case_data.description,
        status=CaseStatus.OPEN,
        priority=case_data.priority or CasePriority.MEDIUM,
        category=case_data.category,
        incident_date=case_data.incident_date,
        location=case_data.location,
        suspect_info=case_data.suspect_info,
        victim_info=case_data.victim_info,
        notes=case_data.notes,
        tags=case_data.tags,
        investigator_id=current_user.id,
    )
    db.add(case)
    db.commit()
    db.refresh(case)

    _log(db, current_user.id, "case_create", case.id, f"Case created: {case.case_number}")
    logger.info(f"Case created: {case.case_number} by user {current_user.username}")

    case_dict = {**case.__dict__, "evidence_count": 0}
    return CaseResponse.model_validate(case_dict)


@router.get("/stats/dashboard")
async def get_dashboard_stats(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Get dashboard statistics."""
    current_user = get_current_user(credentials, db)

    base_query = db.query(Case)
    if current_user.role not in ["admin", "investigator"]:
        base_query = base_query.filter(Case.investigator_id == current_user.id)

    total_cases = base_query.count()
    open_cases = base_query.filter(Case.status == "open").count()
    in_progress = base_query.filter(Case.status == "in_progress").count()
    closed_cases = base_query.filter(Case.status == "closed").count()

    total_evidence = db.query(func.count(Evidence.id)).scalar()
    total_analyses = db.query(func.count(AnalysisResult.id)).scalar()
    suspicious = db.query(func.count(AnalysisResult.id)).filter(
        AnalysisResult.is_suspicious == True
    ).scalar()

    # Cases by priority
    priority_counts = {}
    for priority in ["critical", "high", "medium", "low"]:
        count = base_query.filter(Case.priority == priority).count()
        priority_counts[priority] = count

    # Cases by status
    status_counts = {
        "open": open_cases,
        "in_progress": in_progress,
        "closed": closed_cases,
        "pending_review": base_query.filter(Case.status == "pending_review").count(),
    }

    # Evidence by type
    evidence_by_type = (
        db.query(Evidence.file_type, func.count(Evidence.id))
        .group_by(Evidence.file_type)
        .all()
    )
    evidence_type_dist = [{"type": t, "count": c} for t, c in evidence_by_type]

    # Recent cases
    recent_cases = base_query.order_by(desc(Case.created_at)).limit(5).all()
    recent = [{"id": c.id, "case_number": c.case_number, "title": c.title,
               "status": c.status, "priority": c.priority,
               "created_at": c.created_at.isoformat() if c.created_at else None}
              for c in recent_cases]

    # Monthly case trend (last 6 months)
    from sqlalchemy import extract
    monthly_trend = []
    from datetime import timedelta
    now = datetime.now()
    for i in range(5, -1, -1):
        month_start = (now.replace(day=1) - timedelta(days=i * 30)).replace(day=1)
        month_end = (month_start.replace(day=28) + timedelta(days=4)).replace(day=1)
        count = base_query.filter(
            Case.created_at >= month_start,
            Case.created_at < month_end,
        ).count()
        monthly_trend.append({
            "month": month_start.strftime("%b %Y"),
            "cases": count,
        })

    return {
        "total_cases": total_cases,
        "open_cases": open_cases,
        "in_progress_cases": in_progress,
        "closed_cases": closed_cases,
        "total_evidence": total_evidence,
        "total_analyses": total_analyses,
        "suspicious_findings": suspicious,
        "priority_distribution": priority_counts,
        "status_distribution": status_counts,
        "evidence_type_distribution": evidence_type_dist,
        "recent_cases": recent,
        "monthly_trend": monthly_trend,
        "threat_level": "HIGH" if suspicious > 5 else "MEDIUM" if suspicious > 0 else "LOW",
    }


@router.get("/{case_id}", response_model=CaseResponse)
async def get_case(
    case_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Get a specific case by ID."""
    current_user = get_current_user(credentials, db)

    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    if current_user.role not in ["admin", "investigator"] and case.investigator_id != current_user.id:
        raise HTTPException(status_code=403, detail="Access denied")

    ev_count = db.query(func.count(Evidence.id)).filter(Evidence.case_id == case_id).scalar()
    case_dict = {**case.__dict__, "evidence_count": ev_count}
    return CaseResponse.model_validate(case_dict)


@router.put("/{case_id}", response_model=CaseResponse)
async def update_case(
    case_id: int,
    update_data: CaseUpdate,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Update case details."""
    current_user = get_current_user(credentials, db)

    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    if current_user.role not in ["admin"] and case.investigator_id != current_user.id:
        raise HTTPException(status_code=403, detail="Access denied")

    update_fields = update_data.model_dump(exclude_unset=True)
    for field, value in update_fields.items():
        setattr(case, field, value)

    # Handle case closure
    if update_data.status == "closed" and not case.closed_at:
        case.closed_at = datetime.utcnow()

    db.commit()
    db.refresh(case)

    _log(db, current_user.id, "case_update", case_id, f"Case updated: {case.case_number}")

    ev_count = db.query(func.count(Evidence.id)).filter(Evidence.case_id == case_id).scalar()
    case_dict = {**case.__dict__, "evidence_count": ev_count}
    return CaseResponse.model_validate(case_dict)


@router.delete("/{case_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_case(
    case_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Delete a case (admin only)."""
    current_user = get_current_user(credentials, db)

    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")

    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    db.delete(case)
    db.commit()
    _log(db, current_user.id, "case_delete", case_id, f"Case deleted: {case.case_number}")


@router.get("/{case_id}/timeline")
async def get_case_timeline(
    case_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Get activity timeline for a case."""
    current_user = get_current_user(credentials, db)

    logs = (
        db.query(AuditLog)
        .filter(AuditLog.case_id == case_id)
        .order_by(AuditLog.created_at.desc())
        .limit(50)
        .all()
    )

    return {
        "case_id": case_id,
        "events": [
            {
                "id": log.id,
                "action": log.action,
                "description": log.description,
                "user_id": log.user_id,
                "status": log.status,
                "timestamp": log.created_at.isoformat() if log.created_at else None,
            }
            for log in logs
        ]
    }


@router.get("/{case_id}/evidence")
async def get_case_evidence(
    case_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Get all evidence for a case."""
    current_user = get_current_user(credentials, db)

    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    evidence_items = db.query(Evidence).filter(Evidence.case_id == case_id).all()

    return {
        "case_id": case_id,
        "evidence_count": len(evidence_items),
        "evidence": [
            {
                "id": e.id,
                "filename": e.original_filename,
                "file_type": e.file_type,
                "file_size": e.file_size,
                "md5_hash": e.md5_hash,
                "sha256_hash": e.sha256_hash,
                "status": e.status,
                "entropy": e.entropy,
                "is_malicious": e.is_malicious,
                "threat_score": e.threat_score,
                "uploaded_at": e.uploaded_at.isoformat() if e.uploaded_at else None,
                "analyzed_at": e.analyzed_at.isoformat() if e.analyzed_at else None,
            }
            for e in evidence_items
        ]
    }