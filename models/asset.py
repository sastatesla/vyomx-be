import uuid
from typing import List, Optional
from sqlalchemy import Boolean, Integer, String, Text, ForeignKey, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from backend.models.base import Base, TimestampMixin


class DiscoveredPage(Base, TimestampMixin):
    """A web page discovered during reconnaissance."""
    __tablename__ = "discovered_pages"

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
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    status_code: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    title: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    depth: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    content_type: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    is_login_page: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_admin_page: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_forms: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    headers: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    audit: Mapped["Audit"] = relationship("Audit", back_populates="pages")
    forms: Mapped[List["DiscoveredForm"]] = relationship(
        "DiscoveredForm",
        back_populates="page",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class DiscoveredForm(Base, TimestampMixin):
    """An interactive HTML form discovered on a page."""
    __tablename__ = "discovered_forms"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    page_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("discovered_pages.id", ondelete="CASCADE"),
        nullable=False,
    )
    action: Mapped[str] = mapped_column(String(2048), nullable=False)
    method: Mapped[str] = mapped_column(String(10), default="GET", nullable=False)
    enctype: Mapped[str] = mapped_column(String(100), default="application/x-www-form-urlencoded", nullable=False)
    has_file_upload: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    page: Mapped["DiscoveredPage"] = relationship("DiscoveredPage", back_populates="forms")
    inputs: Mapped[List["FormInput"]] = relationship(
        "FormInput",
        back_populates="form",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class FormInput(Base, TimestampMixin):
    """An input field inside a form."""
    __tablename__ = "form_inputs"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    form_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("discovered_forms.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    input_type: Mapped[str] = mapped_column(String(50), default="text", nullable=False)
    value: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_required: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    form: Mapped["DiscoveredForm"] = relationship("DiscoveredForm", back_populates="inputs")


class DiscoveredEndpoint(Base, TimestampMixin):
    """An API or HTTP service endpoint observed during browsing or analysis."""
    __tablename__ = "discovered_endpoints"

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
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    method: Mapped[str] = mapped_column(String(10), default="GET", nullable=False)
    endpoint_type: Mapped[str] = mapped_column(String(50), default="rest", nullable=False)  # rest | graphql | static | xhr
    status_code: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    requires_auth: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    content_type: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    audit: Mapped["Audit"] = relationship("Audit", back_populates="endpoints")
    parameters: Mapped[List["EndpointParameter"]] = relationship(
        "EndpointParameter",
        back_populates="endpoint",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class EndpointParameter(Base, TimestampMixin):
    """A parameter observed on an endpoint (query, header, body)."""
    __tablename__ = "endpoint_parameters"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    endpoint_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("discovered_endpoints.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    location: Mapped[str] = mapped_column(String(20), default="query", nullable=False)  # query | body | header | path
    sample_value: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    data_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)

    endpoint: Mapped["DiscoveredEndpoint"] = relationship("DiscoveredEndpoint", back_populates="parameters")
