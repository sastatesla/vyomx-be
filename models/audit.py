import uuid
from typing import List, Optional
from sqlalchemy import Boolean, Integer, String, Text, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from backend.models.base import Base, TimestampMixin


class Audit(Base, TimestampMixin):
    """An authorized penetration testing audit session."""
    __tablename__ = "audits"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False, default="Security Audit")
    
    # Workflow status: created | recon_running | recon_completed | testing_approved | testing_running | completed | stopped | error
    status: Mapped[str] = mapped_column(String(50), default="created", nullable=False)
    current_stage: Mapped[str] = mapped_column(String(50), default="created", nullable=False)

    # Authorization & Safety gates
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    active_testing_approved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Authentication & Session context
    auth_headers: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    auth_cookies: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    auth_headers_secondary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Budgets & Limits
    max_requests: Mapped[int] = mapped_column(Integer, default=1000, nullable=False)
    requests_made: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_duration_seconds: Mapped[int] = mapped_column(Integer, default=3600, nullable=False)
    rate_limit_rps: Mapped[int] = mapped_column(Integer, default=10, nullable=False)

    # LangGraph checkpoint reference
    langgraph_thread_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    # Execution error if any
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Relationships
    scopes: Mapped[List["AuditScope"]] = relationship(
        "AuditScope",
        back_populates="audit",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    pages: Mapped[List["DiscoveredPage"]] = relationship(
        "DiscoveredPage",
        back_populates="audit",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    endpoints: Mapped[List["DiscoveredEndpoint"]] = relationship(
        "DiscoveredEndpoint",
        back_populates="audit",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    findings: Mapped[List["Finding"]] = relationship(
        "Finding",
        back_populates="audit",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class AuditScope(Base, TimestampMixin):
    """Explicitly authorized domain/host and path scopes for an audit."""
    __tablename__ = "audit_scopes"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    audit_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("audits.id", ondelete="CASCADE"),
        nullable=False,
    )
    scope_type: Mapped[str] = mapped_column(String(20), default="domain", nullable=False)  # domain | host | cidr | path
    value: Mapped[str] = mapped_column(String(500), nullable=False)
    include_subdomains: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    audit: Mapped["Audit"] = relationship("Audit", back_populates="scopes")
