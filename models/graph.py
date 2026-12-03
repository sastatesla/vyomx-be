import uuid
from typing import Optional
from sqlalchemy import String, Text, ForeignKey, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from backend.models.base import Base, TimestampMixin


class AttackSurfaceNode(Base, TimestampMixin):
    """A node in the attack surface graph.
    
    Types: page | form | input | endpoint | parameter | auth_context | external_dependency | infra_service | finding
    """
    __tablename__ = "attack_surface_nodes"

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
    node_type: Mapped[str] = mapped_column(String(50), nullable=False)
    label: Mapped[str] = mapped_column(String(500), nullable=False)
    reference_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)  # Links to Page.id, Endpoint.id, Finding.id
    node_metadata: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)


class AttackSurfaceEdge(Base, TimestampMixin):
    """A directed edge in the attack surface graph.
    
    Relationships:
    links_to | submits_to | contains | accepts_parameter | requires_auth | affects | communicates_with
    """
    __tablename__ = "attack_surface_edges"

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
    source_node_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("attack_surface_nodes.id", ondelete="CASCADE"),
        nullable=False,
    )
    target_node_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("attack_surface_nodes.id", ondelete="CASCADE"),
        nullable=False,
    )
    relationship: Mapped[str] = mapped_column(String(50), nullable=False)
    edge_metadata: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
