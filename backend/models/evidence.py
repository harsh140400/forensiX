"""
ForensiX - Evidence Model
Digital evidence tracking and chain of custody
"""
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, BigInteger, Float, Index, Boolean
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
import enum
from database import Base


class EvidenceType(str, enum.Enum):
    DISK_IMAGE = "disk_image"
    MEMORY_DUMP = "memory_dump"
    PCAP_FILE = "pcap_file"
    DOCUMENT = "document"
    IMAGE = "image"
    VIDEO = "video"
    AUDIO = "audio"
    ARCHIVE = "archive"
    EXECUTABLE = "executable"
    LOG_FILE = "log_file"
    DATABASE = "database"
    OTHER = "other"


class EvidenceStatus(str, enum.Enum):
    UPLOADED = "uploaded"
    QUEUED = "queued"
    ANALYZING = "analyzing"
    ANALYZED = "analyzed"
    FLAGGED = "flagged"
    CLEAN = "clean"
    ERROR = "error"


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False, index=True)
    
    # File information
    original_filename = Column(String(500), nullable=False)
    stored_filename = Column(String(500), nullable=False)
    file_path = Column(String(1000), nullable=False)
    file_size = Column(BigInteger, nullable=True)
    file_type = Column(String(50), nullable=False, default=EvidenceType.OTHER)
    mime_type = Column(String(100), nullable=True)
    file_extension = Column(String(20), nullable=True)
    
    # Integrity hashes
    md5_hash = Column(String(32), nullable=True, index=True)
    sha1_hash = Column(String(40), nullable=True)
    sha256_hash = Column(String(64), nullable=True, index=True)
    sha512_hash = Column(String(128), nullable=True)
    
    # Analysis metadata
    status = Column(String(20), default=EvidenceStatus.UPLOADED, nullable=False, index=True)
    entropy = Column(Float, nullable=True)
    is_encrypted = Column(Boolean, default=False)
    is_malicious = Column(Boolean, default=False)
    threat_score = Column(Integer, default=0)  # 0-100
    
    # Chain of custody
    chain_of_custody = Column(Text, nullable=True)  # JSON string
    acquisition_method = Column(String(100), nullable=True)
    acquired_by = Column(String(100), nullable=True)
    acquisition_date = Column(DateTime(timezone=True), nullable=True)
    
    # Metadata (JSON)
    file_metadata = Column(Text, nullable=True)  # JSON string
    exif_data = Column(Text, nullable=True)       # JSON string
    
    # Description
    description = Column(Text, nullable=True)
    notes = Column(Text, nullable=True)
    tags = Column(String(500), nullable=True)
    
    # Timestamps
    uploaded_at = Column(DateTime(timezone=True), server_default=func.now())
    analyzed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    # Uploaded by
    uploaded_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    
    # Relationships
    case = relationship("Case", back_populates="evidence")
    analysis_results = relationship("AnalysisResult", back_populates="evidence", cascade="all, delete-orphan")
    uploaded_by = relationship("User", foreign_keys=[uploaded_by_id])
    
    # Indexes
    __table_args__ = (
        Index("idx_evidence_case_status", "case_id", "status"),
        Index("idx_evidence_hashes", "md5_hash", "sha256_hash"),
    )

    def __repr__(self):
        return f"<Evidence(id={self.id}, filename='{self.original_filename}', type='{self.file_type}')>"
