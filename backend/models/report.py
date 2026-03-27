"""
ForensiX - Report Model
PDF report generation and management
"""
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, Boolean, Index, BigInteger
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from database import Base


class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False, index=True)
    author_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    
    # Report metadata
    title = Column(String(500), nullable=False)
    report_type = Column(String(50), nullable=False, default="comprehensive")
    version = Column(String(20), nullable=False, default="1.0")
    classification = Column(String(50), nullable=True, default="Confidential")
    
    # Content
    executive_summary = Column(Text, nullable=True)
    methodology = Column(Text, nullable=True)
    findings = Column(Text, nullable=True)     # JSON string
    conclusions = Column(Text, nullable=True)
    recommendations = Column(Text, nullable=True)
    
    # File
    file_path = Column(String(1000), nullable=True)
    file_size = Column(BigInteger, nullable=True)
    file_format = Column(String(10), nullable=False, default="pdf")
    
    # Status
    is_published = Column(Boolean, default=False)
    is_finalized = Column(Boolean, default=False)
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    published_at = Column(DateTime(timezone=True), nullable=True)
    
    # Relationships
    case = relationship("Case", back_populates="reports")
    author = relationship("User", back_populates="reports")

    def __repr__(self):
        return f"<Report(id={self.id}, title='{self.title[:50]}...')>"


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    
    # Who
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(500), nullable=True)
    
    # What
    action = Column(String(100), nullable=False, index=True)
    resource_type = Column(String(50), nullable=True, index=True)
    resource_id = Column(Integer, nullable=True)
    description = Column(Text, nullable=True)
    
    # Context
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=True, index=True)
    evidence_id = Column(Integer, ForeignKey("evidence.id"), nullable=True)
    
    # Result
    status = Column(String(20), nullable=False, default="success")  # success, failure, error
    error_message = Column(Text, nullable=True)
    
    # Additional data
    extra_data = Column(Text, nullable=True)  # JSON
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    
    # Relationships
    user = relationship("User", back_populates="logs")
    case = relationship("Case", back_populates="logs")
    
    __table_args__ = (
        Index("idx_audit_user_action", "user_id", "action"),
        Index("idx_audit_resource", "resource_type", "resource_id"),
        Index("idx_audit_case_created", "case_id", "created_at"),
    )

    def __repr__(self):
        return f"<AuditLog(id={self.id}, action='{self.action}', user_id={self.user_id})>"