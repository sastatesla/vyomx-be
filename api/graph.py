from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import get_db_session
from backend.models.graph import AttackSurfaceNode, AttackSurfaceEdge

router = APIRouter(prefix="/api/audits/{audit_id}/attack-surface", tags=["Attack Surface"])


class AttackSurfaceNodeSchema(BaseModel):
    id: str
    node_type: str
    label: str
    reference_id: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None


class AttackSurfaceEdgeSchema(BaseModel):
    id: str
    source: str
    target: str
    relationship: str


class AttackSurfaceGraphResponse(BaseModel):
    nodes: List[AttackSurfaceNodeSchema]
    edges: List[AttackSurfaceEdgeSchema]
    metrics: Dict[str, int]


@router.get("", response_model=AttackSurfaceGraphResponse)
async def get_attack_surface(audit_id: str, session: AsyncSession = Depends(get_db_session)):
    """Retrieve the full graph topology of the discovered attack surface."""
    nodes_stmt = select(AttackSurfaceNode).where(AttackSurfaceNode.audit_id == audit_id)
    nodes = (await session.execute(nodes_stmt)).scalars().all()

    edges_stmt = select(AttackSurfaceEdge).where(AttackSurfaceEdge.audit_id == audit_id)
    edges = (await session.execute(edges_stmt)).scalars().all()

    # Calculate metrics breakdown by node type
    metrics: Dict[str, int] = {}
    for n in nodes:
        metrics[n.node_type] = metrics.get(n.node_type, 0) + 1

    return AttackSurfaceGraphResponse(
        nodes=[
            AttackSurfaceNodeSchema(
                id=n.id,
                node_type=n.node_type,
                label=n.label,
                reference_id=n.reference_id,
                metadata=n.node_metadata,
            )
            for n in nodes
        ],
        edges=[
            AttackSurfaceEdgeSchema(
                id=e.id,
                source=e.source_node_id,
                target=e.target_node_id,
                relationship=e.relationship,
            )
            for e in edges
        ],
        metrics=metrics,
    )
