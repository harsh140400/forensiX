"""
ForensiX - Analysis Router
Trigger and retrieve forensic analysis results
"""
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from datetime import datetime
import json, logging

from database import get_db
from models.evidence import Evidence, EvidenceStatus
from models.analysis import AnalysisResult, AnalysisType, AnalysisStatus
from models.report import AuditLog
from schemas import AnalysisRequest, AnalysisResultResponse
from core.security import get_current_user
from services.file_analysis import file_analysis_service
from services.metadata_service import metadata_service
from services.network_analysis import network_service
from services.memory_forensics import memory_service

router = APIRouter(prefix="/analysis", tags=["Analysis"])
security = HTTPBearer(auto_error=False)
logger = logging.getLogger(__name__)


async def _run_analysis_task(
    analysis_id: int, evidence_id: int, analysis_type: str,
    file_path: str, options: dict, user_id: int, db: Session
):
    """Background analysis task dispatcher."""
    analysis = db.query(AnalysisResult).filter(AnalysisResult.id == analysis_id).first()
    if not analysis:
        return

    analysis.status = AnalysisStatus.RUNNING
    analysis.started_at = datetime.utcnow()
    db.commit()

    try:
        result_data = {}
        findings = []
        is_suspicious = False
        severity = "info"

        # ── FILE HASH ──────────────────────────────────────────────────────
        if analysis_type == AnalysisType.FILE_HASH:
            result_data = file_analysis_service.calculate_hashes(file_path)
            analysis.result_summary = (
                f"MD5: {result_data.get('md5', 'N/A')[:16]}... | "
                f"SHA256: {result_data.get('sha256', 'N/A')[:16]}..."
            )
            # Update evidence hashes
            evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
            if evidence:
                evidence.md5_hash = result_data.get("md5")
                evidence.sha256_hash = result_data.get("sha256")
                db.commit()

        # ── ENTROPY ────────────────────────────────────────────────────────
        elif analysis_type == AnalysisType.ENTROPY:
            result_data = file_analysis_service.calculate_entropy(file_path)
            entropy_val = result_data.get("entropy", 0)
            analysis.result_summary = (
                f"Entropy: {entropy_val:.4f} bits - {result_data.get('interpretation', 'N/A')}"
            )
            if entropy_val > 7.5:
                is_suspicious = True
                severity = "high"
                findings.append(f"Very high entropy ({entropy_val:.4f}) - possible encryption or packing")
            elif entropy_val > 7.0:
                is_suspicious = True
                severity = "medium"
                findings.append(f"High entropy ({entropy_val:.4f}) - likely compressed or packed")

        # ── YARA SCAN ──────────────────────────────────────────────────────
        elif analysis_type == AnalysisType.YARA_SCAN:
            result_data = file_analysis_service.yara_scan(file_path)
            match_count = result_data.get("match_count", 0)
            analysis.result_summary = (
                f"YARA scan: {match_count} rule(s) matched"
            )
            if match_count > 0:
                is_suspicious = True
                severity = "critical" if match_count > 3 else "high"
                findings = [f"YARA match: {m['rule']}" for m in result_data.get("matches", [])]
                # Update evidence
                evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
                if evidence:
                    evidence.is_malicious = True
                    evidence.threat_score = min(100, match_count * 25)
                    db.commit()

        # ── PE ANALYSIS ────────────────────────────────────────────────────
        elif analysis_type == AnalysisType.PE_ANALYSIS:
            result_data = file_analysis_service.analyze_pe(file_path)
            is_pe = result_data.get("is_pe", False)
            dangerous = result_data.get("dangerous_imports", [])
            analysis.result_summary = (
                f"PE File: {'Yes' if is_pe else 'No'} | "
                f"Dangerous imports: {len(dangerous)} | "
                f"Compile time: {result_data.get('compile_time', 'Unknown')}"
            )
            if dangerous:
                is_suspicious = True
                severity = "high"
                findings = [f"Dangerous import: {func}" for func in dangerous]
            if result_data.get("high_entropy_sections"):
                findings.append(f"High-entropy PE sections detected: {len(result_data['high_entropy_sections'])}")

        # ── METADATA ───────────────────────────────────────────────────────
        elif analysis_type == AnalysisType.METADATA:
            result_data = metadata_service.extract_all_metadata(file_path)
            analysis.result_summary = f"Metadata extracted: {result_data.get('type', 'generic')} file"
            if result_data.get("exif", {}).get("has_gps"):
                findings.append("GPS coordinates found in file metadata - privacy concern")
                is_suspicious = True
                severity = "medium"

        # ── EXIF ───────────────────────────────────────────────────────────
        elif analysis_type == AnalysisType.EXIF:
            result_data = metadata_service.extract_exif(file_path)
            field_count = result_data.get("field_count", 0)
            analysis.result_summary = f"EXIF data: {field_count} fields extracted"
            if result_data.get("privacy_concern"):
                findings.append("File contains GPS location data")

        # ── NETWORK PCAP ───────────────────────────────────────────────────
        elif analysis_type == AnalysisType.NETWORK_PCAP:
            result_data = network_service.analyze_pcap(file_path)
            total_packets = result_data.get("stats", {}).get("total_packets", 0)
            suspicious_count = len(result_data.get("suspicious_activity", []))
            analysis.result_summary = (
                f"PCAP: {total_packets} packets analyzed | "
                f"{suspicious_count} suspicious patterns | "
                f"{result_data.get('unique_src_ips', 0)} unique source IPs"
            )
            if suspicious_count > 0:
                is_suspicious = True
                severity = "high"
                findings = [s["description"] for s in result_data.get("suspicious_activity", [])]
            # Extract IOCs
            iocs = network_service.extract_network_iocs(result_data)
            analysis.indicators = json.dumps(iocs)

        # ── MEMORY FORENSICS ───────────────────────────────────────────────
        elif analysis_type == AnalysisType.MEMORY_FORENSICS:
            result_data = memory_service.full_memory_analysis(file_path)
            suspicious_procs = result_data.get("suspicious_processes", [])
            analysis.result_summary = (
                f"Memory forensics: {len(result_data.get('processes', {}).get('processes', []))} "
                f"processes | {len(suspicious_procs)} suspicious"
            )
            if suspicious_procs:
                is_suspicious = True
                severity = "critical"
                findings = [f"Suspicious process: {p['name']} - {', '.join(p.get('flags', []))}"
                            for p in suspicious_procs]

        # ── STRING EXTRACTION ──────────────────────────────────────────────
        elif analysis_type == AnalysisType.STRING_EXTRACTION:
            result_data = file_analysis_service.extract_strings(file_path)
            ioc_count = result_data.get("ioc_count", 0)
            analysis.result_summary = (
                f"Strings: {result_data.get('total_strings', 0)} found | "
                f"IOCs: {ioc_count} | "
                f"URLs: {len(result_data.get('urls', []))}"
            )
            if ioc_count > 0:
                is_suspicious = True
                severity = "medium"
                findings = [f"URL found: {url}" for url in result_data.get("urls", [])[:5]]
                findings += [f"IP found: {ip}" for ip in result_data.get("ip_addresses", [])[:5]]
            # Store IOCs
            iocs = (
                [{"type": "url", "value": u} for u in result_data.get("urls", [])] +
                [{"type": "ip", "value": ip} for ip in result_data.get("ip_addresses", [])] +
                [{"type": "email", "value": e} for e in result_data.get("emails", [])]
            )
            analysis.indicators = json.dumps(iocs)

        # Store results
        analysis.result_data = json.dumps(result_data, default=str)
        analysis.findings = json.dumps(findings)
        analysis.is_suspicious = is_suspicious
        analysis.severity = severity
        analysis.status = AnalysisStatus.COMPLETED
        analysis.completed_at = datetime.utcnow()
        analysis.progress = 100

        if analysis.started_at:
            duration = (datetime.utcnow() - analysis.started_at).total_seconds()
            analysis.duration_seconds = duration

        db.commit()

        # Update evidence status
        evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
        if evidence:
            evidence.status = EvidenceStatus.FLAGGED if is_suspicious else EvidenceStatus.ANALYZED
            evidence.analyzed_at = datetime.utcnow()
            db.commit()

        logger.info(f"Analysis {analysis_id} completed: {analysis_type} - suspicious={is_suspicious}")

    except Exception as e:
        logger.error(f"Analysis {analysis_id} failed: {e}")
        analysis.status = AnalysisStatus.FAILED
        analysis.error_message = str(e)
        analysis.completed_at = datetime.utcnow()
        db.commit()


@router.post("/run")
async def run_analysis(
    request: AnalysisRequest,
    background_tasks: BackgroundTasks,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Trigger forensic analysis on evidence."""
    current_user = get_current_user(credentials, db)

    evidence = db.query(Evidence).filter(Evidence.id == request.evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    if not os.path.exists(evidence.file_path):
        raise HTTPException(status_code=400, detail="Evidence file not found on disk")

    analysis_names = {
        AnalysisType.FILE_HASH: "Cryptographic Hash Analysis",
        AnalysisType.ENTROPY: "Shannon Entropy Calculation",
        AnalysisType.YARA_SCAN: "YARA Malware Scan",
        AnalysisType.PE_ANALYSIS: "PE File Analysis",
        AnalysisType.METADATA: "Metadata Extraction",
        AnalysisType.EXIF: "EXIF Data Extraction",
        AnalysisType.NETWORK_PCAP: "PCAP Network Analysis",
        AnalysisType.MEMORY_FORENSICS: "Memory Forensics (Volatility)",
        AnalysisType.STRING_EXTRACTION: "String & IOC Extraction",
        AnalysisType.FILE_RECOVERY: "File Recovery",
        AnalysisType.TIMELINE: "Timeline Reconstruction",
    }

    created_analyses = []
    for analysis_type in request.analysis_types:
        # Create analysis record
        analysis = AnalysisResult(
            evidence_id=evidence.id,
            case_id=evidence.case_id,
            analysis_type=analysis_type,
            analysis_name=analysis_names.get(analysis_type, analysis_type),
            status=AnalysisStatus.PENDING,
            progress=0,
            tool_name="ForensiX Engine",
            tool_version="1.0.0",
            performed_by_id=current_user.id,
        )
        db.add(analysis)
        db.commit()
        db.refresh(analysis)

        background_tasks.add_task(
            _run_analysis_task,
            analysis.id, evidence.id, analysis_type,
            evidence.file_path, request.options or {},
            current_user.id, db,
        )

        created_analyses.append({
            "analysis_id": analysis.id,
            "analysis_type": analysis_type,
            "analysis_name": analysis_names.get(analysis_type, analysis_type),
            "status": "queued",
        })

    # Log
    log = AuditLog(
        user_id=current_user.id,
        action="analysis_triggered",
        resource_type="evidence",
        resource_id=evidence.id,
        case_id=evidence.case_id,
        description=f"Analysis triggered: {', '.join(request.analysis_types)}",
    )
    db.add(log)
    db.commit()

    return {
        "message": f"{len(created_analyses)} analysis task(s) queued",
        "evidence_id": evidence.id,
        "analyses": created_analyses,
    }


import os


@router.get("/results/{evidence_id}")
async def get_analysis_results(
    evidence_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Get all analysis results for a piece of evidence."""
    current_user = get_current_user(credentials, db)

    results = (
        db.query(AnalysisResult)
        .filter(AnalysisResult.evidence_id == evidence_id)
        .order_by(AnalysisResult.created_at.desc())
        .all()
    )

    return {
        "evidence_id": evidence_id,
        "result_count": len(results),
        "results": [
            {
                "id": r.id,
                "analysis_type": r.analysis_type,
                "analysis_name": r.analysis_name,
                "status": r.status,
                "progress": r.progress,
                "result_summary": r.result_summary,
                "result_data": json.loads(r.result_data) if r.result_data else None,
                "findings": json.loads(r.findings) if r.findings else [],
                "indicators": json.loads(r.indicators) if r.indicators else [],
                "is_suspicious": r.is_suspicious,
                "severity": r.severity,
                "confidence_score": r.confidence_score,
                "tool_name": r.tool_name,
                "error_message": r.error_message,
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "completed_at": r.completed_at.isoformat() if r.completed_at else None,
                "duration_seconds": r.duration_seconds,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in results
        ]
    }


@router.get("/result/{analysis_id}")
async def get_single_result(
    analysis_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Get a single analysis result."""
    current_user = get_current_user(credentials, db)

    result = db.query(AnalysisResult).filter(AnalysisResult.id == analysis_id).first()
    if not result:
        raise HTTPException(status_code=404, detail="Analysis result not found")

    return {
        "id": result.id,
        "evidence_id": result.evidence_id,
        "case_id": result.case_id,
        "analysis_type": result.analysis_type,
        "analysis_name": result.analysis_name,
        "status": result.status,
        "progress": result.progress,
        "result_summary": result.result_summary,
        "result_data": json.loads(result.result_data) if result.result_data else None,
        "findings": json.loads(result.findings) if result.findings else [],
        "indicators": json.loads(result.indicators) if result.indicators else [],
        "is_suspicious": result.is_suspicious,
        "severity": result.severity,
        "tool_name": result.tool_name,
        "error_message": result.error_message,
        "started_at": result.started_at.isoformat() if result.started_at else None,
        "completed_at": result.completed_at.isoformat() if result.completed_at else None,
        "duration_seconds": result.duration_seconds,
    }


@router.get("/case/{case_id}/summary")
async def get_case_analysis_summary(
    case_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    """Get analysis summary for an entire case."""
    current_user = get_current_user(credentials, db)

    results = db.query(AnalysisResult).filter(AnalysisResult.case_id == case_id).all()

    type_summary = {}
    for r in results:
        t = r.analysis_type
        if t not in type_summary:
            type_summary[t] = {"total": 0, "suspicious": 0, "completed": 0}
        type_summary[t]["total"] += 1
        if r.is_suspicious:
            type_summary[t]["suspicious"] += 1
        if r.status == "completed":
            type_summary[t]["completed"] += 1

    iocs = []
    for r in results:
        if r.indicators:
            try:
                iocs.extend(json.loads(r.indicators))
            except Exception:
                pass

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for r in results:
        if r.severity:
            severity_counts[r.severity] = severity_counts.get(r.severity, 0) + 1

    return {
        "case_id": case_id,
        "total_analyses": len(results),
        "suspicious_count": sum(1 for r in results if r.is_suspicious),
        "completed_count": sum(1 for r in results if r.status == "completed"),
        "failed_count": sum(1 for r in results if r.status == "failed"),
        "type_summary": type_summary,
        "severity_distribution": severity_counts,
        "total_iocs": len(iocs),
        "unique_iocs": len({i.get("value") for i in iocs if i.get("value")}),
        "iocs_sample": iocs[:20],
    }
