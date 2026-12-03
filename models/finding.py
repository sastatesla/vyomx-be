import uuid
from typing import List, Optional
from sqlalchemy import Float, String, Text, ForeignKey, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from backend.models.base import Base, TimestampMixin


class Finding(Base, TimestampMixin):
    """A security finding or vulnerability identified during the audit."""
    __tablename__ = "findings"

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
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    category: Mapped[str] = mapped_column(String(100), nullable=False)  # xss | sqli | idor | ssrf | headers | etc.
    severity: Mapped[str] = mapped_column(String(20), nullable=False)  # critical | high | medium | low | info
    confidence: Mapped[str] = mapped_column(String(20), nullable=False)  # confirmed | high | medium | low
    
    # Finding state machine:
    # potential | confirmed | false_positive | inconclusive | needs_manual_review | fixed | reopened
    status: Mapped[str] = mapped_column(String(30), default="potential", nullable=False)

    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)

    description: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    affected_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    reproduction_steps: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    audit: Mapped["Audit"] = relationship("Audit", back_populates="findings")
    evidences: Mapped[List["FindingEvidence"]] = relationship(
        "FindingEvidence",
        back_populates="finding",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class FindingEvidence(Base, TimestampMixin):
    """Structured evidence backing a security finding."""
    __tablename__ = "finding_evidences"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    finding_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
    )
    test_id: Mapped[str] = mapped_column(String(100), nullable=False)
    request_method: Mapped[str] = mapped_column(String(10), nullable=False)
    request_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    request_headers: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    request_body: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    response_status: Mapped[Optional[int]] = mapped_column(nullable=True)
    response_headers: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    response_excerpt: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    response_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    hypothesis: Mapped[str] = mapped_column(Text, nullable=False)
    expected_behavior: Mapped[str] = mapped_column(Text, nullable=False)
    actual_observation: Mapped[str] = mapped_column(Text, nullable=False)
    validation_outcome: Mapped[str] = mapped_column(String(50), nullable=False)

    finding: Mapped["Finding"] = relationship("Finding", back_populates="evidences")
