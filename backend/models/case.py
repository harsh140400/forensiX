"""
ForensiX - Case Model
Forensic investigation case management
"""
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, Enum, Index
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
import enum
from database import Base


class CaseStatus(str, enum.Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    PENDING_REVIEW = "pending_review"
    CLOSED = "closed"
    ARCHIVED = "archived"


class CasePriority(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    case_number = Column(String(50), unique=True, index=True, nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(20), default=CaseStatus.OPEN, nullable=False, index=True)
    priority = Column(String(10), default=CasePriority.MEDIUM, nullable=False, index=True)
    category = Column(String(100), nullable=True)  # e.g., Cybercrime, Data Breach, etc.
    
    # Investigation details
    incident_date = Column(DateTime(timezone=True), nullable=True)
    location = Column(String(255), nullable=True)
    suspect_info = Column(Text, nullable=True)
    victim_info = Column(Text, nullable=True)
    notes = Column(Text, nullable=True)
    tags = Column(String(500), nullable=True)  # Comma-separated tags
    
    # Assignment
    investigator_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    closed_at = Column(DateTime(timezone=True), nullable=True)
    
    # Relationships
    investigator = relationship("User", back_populates="cases", foreign_keys=[investigator_id])
    evidence = relationship("Evidence", back_populates="case", cascade="all, delete-orphan")
    analysis_results = relationship("AnalysisResult", back_populates="case")
    reports = relationship("Report", back_populates="case")
    logs = relationship("AuditLog", back_populates="case")

    # Indexes
    __table_args__ = (
        Index("idx_case_status_priority", "status", "priority"),
        Index("idx_case_investigator_status", "investigator_id", "status"),
    )

    def __repr__(self):
        return f"<Case(id={self.id}, number='{self.case_number}', status='{self.status}')>"
