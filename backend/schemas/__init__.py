"""
ForensiX - Case, Evidence, Analysis Schemas
"""
from pydantic import BaseModel, Field
from typing import Optional, List, Any, Dict
from datetime import datetime


# ─── CASE SCHEMAS ────────────────────────────────────────────────────────────

class CaseCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    priority: str = Field(default="medium")
    category: Optional[str] = None
    incident_date: Optional[datetime] = None
    location: Optional[str] = None
    suspect_info: Optional[str] = None
    victim_info: Optional[str] = None
    notes: Optional[str] = None
    tags: Optional[str] = None


class CaseUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[str] = None
    category: Optional[str] = None
    incident_date: Optional[datetime] = None
    location: Optional[str] = None
    suspect_info: Optional[str] = None
    victim_info: Optional[str] = None
    notes: Optional[str] = None
    tags: Optional[str] = None


class CaseResponse(BaseModel):
    id: int
    case_number: str
    title: str
    description: Optional[str]
    status: str
    priority: str
    category: Optional[str]
    incident_date: Optional[datetime]
    location: Optional[str]
    tags: Optional[str]
    investigator_id: int
    evidence_count: Optional[int] = 0
    created_at: datetime
    updated_at: Optional[datetime]
    closed_at: Optional[datetime]

    class Config:
        from_attributes = True


class CaseListResponse(BaseModel):
    cases: List[CaseResponse]
    total: int
    page: int
    page_size: int
    pages: int


# ─── EVIDENCE SCHEMAS ─────────────────────────────────────────────────────────

class EvidenceResponse(BaseModel):
    id: int
    case_id: int
    original_filename: str
    file_size: Optional[int]
    file_type: str
    mime_type: Optional[str]
    md5_hash: Optional[str]
    sha256_hash: Optional[str]
    status: str
    entropy: Optional[float]
    is_malicious: Optional[bool]
    threat_score: Optional[int]
    description: Optional[str]
    tags: Optional[str]
    uploaded_at: datetime
    analyzed_at: Optional[datetime]

    class Config:
        from_attributes = True


# ─── ANALYSIS SCHEMAS ─────────────────────────────────────────────────────────

class AnalysisRequest(BaseModel):
    evidence_id: int
    analysis_types: List[str] = Field(..., min_items=1)
    options: Optional[Dict[str, Any]] = {}


class AnalysisResultResponse(BaseModel):
    id: int
    evidence_id: int
    case_id: int
    analysis_type: str
    analysis_name: str
    status: str
    progress: int
    result_summary: Optional[str]
    result_data: Optional[str]
    indicators: Optional[str]
    findings: Optional[str]
    is_suspicious: bool
    severity: Optional[str]
    confidence_score: Optional[float]
    tool_name: Optional[str]
    error_message: Optional[str]
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    duration_seconds: Optional[float]
    created_at: datetime

    class Config:
        from_attributes = True


# ─── REPORT SCHEMAS ───────────────────────────────────────────────────────────

class ReportCreate(BaseModel):
    case_id: int
    title: str = Field(..., min_length=1)
    report_type: str = Field(default="comprehensive")
    classification: str = Field(default="Confidential")
    executive_summary: Optional[str] = None
    methodology: Optional[str] = None
    conclusions: Optional[str] = None
    recommendations: Optional[str] = None


class ReportResponse(BaseModel):
    id: int
    case_id: int
    title: str
    report_type: str
    classification: str
    version: str
    is_published: bool
    is_finalized: bool
    file_path: Optional[str]
    file_size: Optional[int]
    created_at: datetime
    published_at: Optional[datetime]

    class Config:
        from_attributes = True


# ─── DASHBOARD SCHEMAS ────────────────────────────────────────────────────────

class DashboardStats(BaseModel):
    total_cases: int
    open_cases: int
    closed_cases: int
    total_evidence: int
    total_analyses: int
    suspicious_files: int
    reports_generated: int
    recent_activity: List[Dict[str, Any]]


class PaginationParams(BaseModel):
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)
    search: Optional[str] = None
    sort_by: Optional[str] = None
    sort_order: str = Field(default="desc")
