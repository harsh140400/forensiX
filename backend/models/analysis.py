"""
ForensiX - Analysis Result Model
Stores results from all forensic analysis modules
"""
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, Float, Boolean, Index
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
import enum
from database import Base


class AnalysisType(str, enum.Enum):
    FILE_HASH = "file_hash"
    ENTROPY = "entropy"
    YARA_SCAN = "yara_scan"
    PE_ANALYSIS = "pe_analysis"
    METADATA = "metadata"
    EXIF = "exif"
    NETWORK_PCAP = "network_pcap"
    MEMORY_FORENSICS = "memory_forensics"
    FILE_RECOVERY = "file_recovery"
    FILE_CARVING = "file_carving"
    TIMELINE = "timeline"
    STRING_EXTRACTION = "string_extraction"
    ANOMALY_DETECTION = "anomaly_detection"


class AnalysisStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AnalysisResult(Base):
    __tablename__ = "analysis_results"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    evidence_id = Column(Integer, ForeignKey("evidence.id"), nullable=False, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False, index=True)
    
    # Analysis metadata
    analysis_type = Column(String(50), nullable=False, index=True)
    analysis_name = Column(String(200), nullable=False)
    status = Column(String(20), default=AnalysisStatus.PENDING, nullable=False)
    progress = Column(Integer, default=0)  # 0-100
    
    # Results
    result_summary = Column(Text, nullable=True)
    result_data = Column(Text, nullable=True)      # JSON string - detailed results
    indicators = Column(Text, nullable=True)        # JSON - IOCs found
    findings = Column(Text, nullable=True)          # JSON - forensic findings
    
    # Flags
    is_suspicious = Column(Boolean, default=False)
    severity = Column(String(20), nullable=True)   # info, low, medium, high, critical
    confidence_score = Column(Float, nullable=True) # 0.0 - 1.0
    
    # Tool information
    tool_name = Column(String(100), nullable=True)
    tool_version = Column(String(50), nullable=True)
    command_used = Column(Text, nullable=True)
    
    # Error handling
    error_message = Column(Text, nullable=True)
    
    # Timing
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    duration_seconds = Column(Float, nullable=True)
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    # Performed by
    performed_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    
    # Relationships
    evidence = relationship("Evidence", back_populates="analysis_results")
    case = relationship("Case", back_populates="analysis_results")
    performed_by = relationship("User", foreign_keys=[performed_by_id])
    
    # Indexes
    __table_args__ = (
        Index("idx_analysis_case_type", "case_id", "analysis_type"),
        Index("idx_analysis_evidence_status", "evidence_id", "status"),
    )

    def __repr__(self):
        return f"<AnalysisResult(id={self.id}, type='{self.analysis_type}', status='{self.status}')>"
