"""
ForensiX - Upload Router
Secure file upload with integrity verification and chain of custody
"""
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, BackgroundTasks
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from typing import Optional, List
from datetime import datetime
import os, shutil, hashlib, uuid, logging, json, mimetypes

from database import get_db
from models.evidence import Evidence, EvidenceType, EvidenceStatus
from models.case import Case
from models.report import AuditLog
from core.security import get_current_user
from config import settings
from services.file_analysis import file_analysis_service

router = APIRouter(prefix="/upload", tags=["File Upload"])
security = HTTPBearer(auto_error=False)
logger = logging.getLogger(__name__)

UPLOAD_DIR = settings.UPLOAD_DIR
MAX_FILE_SIZE = settings.MAX_FILE_SIZE


def _determine_evidence_type(filename: str, mime: str) -> str:
    ext = os.path.splitext(filename)[1].lower()
    if ext in [".dd", ".img", ".iso", ".raw", ".bin", ".e01"]:
        return EvidenceType.DISK_IMAGE
    if ext in [".mem", ".raw", ".dmp", ".vmem", ".vmss"]:
        return EvidenceType.MEMORY_DUMP
    if ext in [".pcap", ".pcapng", ".cap"]:
        return EvidenceType.PCAP_FILE
    if ext in [".pdf"]:
        return EvidenceType.DOCUMENT
    if ext in [".docx", ".doc", ".xlsx", ".xls", ".pptx", ".txt", ".csv"]:
        return EvidenceType.DOCUMENT
    if ext in [".exe", ".dll", ".so", ".elf"]:
        return EvidenceType.EXECUTABLE
    if ext in [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff", ".webp"]:
        return EvidenceType.IMAGE
    if ext in [".mp4", ".avi", ".mkv", ".mov", ".wmv"]:
        return EvidenceType.VIDEO
    if ext in [".mp3", ".wav", ".flac", ".ogg", ".m4a"]:
        return EvidenceType.AUDIO
    if ext in [".zip", ".rar", ".7z", ".tar", ".gz"]:
        return EvidenceType.ARCHIVE
    if ext in [".log", ".evtx"]:
        return EvidenceType.LOG_FILE
    if ext in [".db", ".sqlite", ".sqlite3", ".mdb"]:
        return EvidenceType.DATABASE
    return EvidenceType.OTHER


def _get_upload_subdir(evidence_type: str) -> str:
    mapping = {
        EvidenceType.DISK_IMAGE: "disk_images",
        EvidenceType.MEMORY_DUMP: "memory_dumps",
        EvidenceType.PCAP_FILE: "pcap_files",
    }
    return mapping.get(evidence_type, "evidence")


def _calculate_file_hashes(file_path: str) -> dict:
    """Calculate all hashes in a single pass."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()

    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            sha512.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "sha512": sha512.hexdigest(),
    }


async def _background_hash_and_analysis(evidence_id: int, file_path: str, db: Session):
    """Background task: compute hashes and run basic analysis."""
    try:
        evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
        if not evidence:
            return

        evidence.status = EvidenceStatus.ANALYZING
        db.commit()

        # Calculate hashes
        hashes = _calculate_file_hashes(file_path)
        evidence.md5_hash = hashes["md5"]
        evidence.sha1_hash = hashes["sha1"]
        evidence.sha256_hash = hashes["sha256"]
        evidence.sha512_hash = hashes["sha512"]

        # Calculate entropy
        try:
            entropy_result = file_analysis_service.calculate_entropy(file_path)
            evidence.entropy = entropy_result.get("entropy")
            evidence.is_encrypted = entropy_result.get("is_encrypted", False)
        except Exception:
            pass

        evidence.status = EvidenceStatus.ANALYZED
        evidence.analyzed_at = datetime.utcnow()
        db.commit()
        logger.info(f"Background analysis complete for evidence {evidence_id}")
    except Exception as e:
        logger.error(f"Background analysis failed for evidence {evidence_id}: {e}")
        try:
            evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
            if evidence:
                evidence.status = EvidenceStatus.ERROR
                db.commit()
        except Exception:
            pass


@router.post("/evidence/{case_id}")
async def upload_evidence(
    case_id: int,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    description: Optional[str] = Form(None),
    tags: Optional[str] = Form(None),
    acquisition_method: Optional[str] = Form(None),
    notes: Optional[str] = Form(None),
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Upload evidence file for a case."""
    current_user = get_current_user(credentials, db)

    # Verify case exists
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    if not file.filename:
        raise HTTPException(status_code=400, detail="No file provided")

    # Determine type and storage directory
    evidence_type = _determine_evidence_type(file.filename, file.content_type or "")
    subdir = _get_upload_subdir(evidence_type)
    upload_path = os.path.join(UPLOAD_DIR, subdir)
    os.makedirs(upload_path, exist_ok=True)

    # Generate unique stored filename
    ext = os.path.splitext(file.filename)[1]
    unique_id = str(uuid.uuid4())[:8]
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    stored_filename = f"{timestamp}_{unique_id}{ext}"
    file_path = os.path.join(upload_path, stored_filename)

    # Stream file to disk
    file_size = 0
    try:
        with open(file_path, "wb") as buffer:
            while True:
                chunk = await file.read(65536)
                if not chunk:
                    break
                file_size += len(chunk)
                if file_size > MAX_FILE_SIZE:
                    os.remove(file_path)
                    raise HTTPException(status_code=413, detail=f"File too large. Max: {MAX_FILE_SIZE // (1024**3)}GB")
                buffer.write(chunk)
    except HTTPException:
        raise
    except Exception as e:
        if os.path.exists(file_path):
            os.remove(file_path)
        raise HTTPException(status_code=500, detail=f"Upload failed: {str(e)}")

    # Get MIME type
    mime_type = file.content_type or mimetypes.guess_type(file.filename)[0] or "application/octet-stream"

    # Chain of custody record
    chain_of_custody = {
        "acquired_by": current_user.full_name,
        "acquired_at": datetime.utcnow().isoformat(),
        "acquisition_method": acquisition_method or "digital_upload",
        "original_filename": file.filename,
        "upload_ip": "system",
    }

    # Create Evidence record
    evidence = Evidence(
        case_id=case_id,
        original_filename=file.filename,
        stored_filename=stored_filename,
        file_path=file_path,
        file_size=file_size,
        file_type=evidence_type,
        mime_type=mime_type,
        file_extension=ext.lower(),
        status=EvidenceStatus.UPLOADED,
        description=description,
        tags=tags,
        notes=notes,
        acquisition_method=acquisition_method or "digital_upload",
        acquired_by=current_user.full_name,
        acquisition_date=datetime.utcnow(),
        chain_of_custody=json.dumps(chain_of_custody),
        uploaded_by_id=current_user.id,
    )
    db.add(evidence)
    db.commit()
    db.refresh(evidence)

    # Log
    log = AuditLog(
        user_id=current_user.id,
        action="evidence_upload",
        resource_type="evidence",
        resource_id=evidence.id,
        case_id=case_id,
        description=f"Evidence uploaded: {file.filename} ({file_size} bytes)",
    )
    db.add(log)
    db.commit()

    # Queue background hashing and analysis
    background_tasks.add_task(_background_hash_and_analysis, evidence.id, file_path, db)

    logger.info(f"Evidence uploaded: {file.filename} -> case {case_id} by {current_user.username}")

    return {
        "message": "Evidence uploaded successfully",
        "evidence_id": evidence.id,
        "case_id": case_id,
        "filename": file.filename,
        "stored_as": stored_filename,
        "file_size": file_size,
        "file_type": evidence_type,
        "status": "uploaded",
        "analysis_queued": True,
    }


@router.post("/evidence/{case_id}/bulk")
async def upload_bulk_evidence(
    case_id: int,
    background_tasks: BackgroundTasks,
    files: List[UploadFile] = File(...),
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Upload multiple evidence files at once."""
    current_user = get_current_user(credentials, db)

    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    if len(files) > 10:
        raise HTTPException(status_code=400, detail="Maximum 10 files per bulk upload")

    results = []
    for file in files:
        try:
            evidence_type = _determine_evidence_type(file.filename, file.content_type or "")
            subdir = _get_upload_subdir(evidence_type)
            upload_path = os.path.join(UPLOAD_DIR, subdir)
            os.makedirs(upload_path, exist_ok=True)

            ext = os.path.splitext(file.filename)[1]
            stored_filename = f"{datetime.now().strftime('%Y%m%d_%H%M%S')}_{str(uuid.uuid4())[:6]}{ext}"
            file_path = os.path.join(upload_path, stored_filename)

            file_size = 0
            with open(file_path, "wb") as buffer:
                while True:
                    chunk = await file.read(65536)
                    if not chunk:
                        break
                    file_size += len(chunk)
                    buffer.write(chunk)

            evidence = Evidence(
                case_id=case_id,
                original_filename=file.filename,
                stored_filename=stored_filename,
                file_path=file_path,
                file_size=file_size,
                file_type=evidence_type,
                mime_type=file.content_type,
                file_extension=ext.lower(),
                status=EvidenceStatus.UPLOADED,
                acquired_by=current_user.full_name,
                acquisition_date=datetime.utcnow(),
                uploaded_by_id=current_user.id,
            )
            db.add(evidence)
            db.commit()
            db.refresh(evidence)

            background_tasks.add_task(_background_hash_and_analysis, evidence.id, file_path, db)

            results.append({
                "filename": file.filename,
                "evidence_id": evidence.id,
                "file_size": file_size,
                "status": "uploaded",
            })
        except Exception as e:
            results.append({"filename": file.filename, "status": "error", "error": str(e)})

    return {"results": results, "total_uploaded": len([r for r in results if r["status"] == "uploaded"])}


@router.delete("/evidence/{evidence_id}")
async def delete_evidence(
    evidence_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Delete evidence file (admin/analyst only)."""
    current_user = get_current_user(credentials, db)

    if current_user.role not in ["admin", "analyst"]:
        raise HTTPException(status_code=403, detail="Insufficient permissions")

    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    # Delete physical file
    if os.path.exists(evidence.file_path):
        os.remove(evidence.file_path)

    db.delete(evidence)
    db.commit()

    return {"message": "Evidence deleted", "evidence_id": evidence_id}


@router.get("/evidence/{evidence_id}/info")
async def get_evidence_info(
    evidence_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Get evidence file information."""
    current_user = get_current_user(credentials, db)

    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    return {
        "id": evidence.id,
        "case_id": evidence.case_id,
        "original_filename": evidence.original_filename,
        "file_size": evidence.file_size,
        "file_type": evidence.file_type,
        "mime_type": evidence.mime_type,
        "md5_hash": evidence.md5_hash,
        "sha1_hash": evidence.sha1_hash,
        "sha256_hash": evidence.sha256_hash,
        "status": evidence.status,
        "entropy": evidence.entropy,
        "is_encrypted": evidence.is_encrypted,
        "is_malicious": evidence.is_malicious,
        "threat_score": evidence.threat_score,
        "chain_of_custody": json.loads(evidence.chain_of_custody) if evidence.chain_of_custody else None,
        "uploaded_at": evidence.uploaded_at.isoformat() if evidence.uploaded_at else None,
        "analyzed_at": evidence.analyzed_at.isoformat() if evidence.analyzed_at else None,
        "description": evidence.description,
        "tags": evidence.tags,
        "notes": evidence.notes,
    }
