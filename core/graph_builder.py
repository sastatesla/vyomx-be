import logging
from sqlalchemy import select, delete
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.asset import DiscoveredPage, DiscoveredEndpoint, DiscoveredForm
from backend.models.graph import AttackSurfaceNode, AttackSurfaceEdge

logger = logging.getLogger(__name__)


async def build_attack_surface_graph(audit_id: str, session: AsyncSession) -> dict:
    """Build or rebuild the attack surface graph topology for an audit."""
    # Clear previous graph for this audit to maintain consistency
    await session.execute(delete(AttackSurfaceEdge).where(AttackSurfaceEdge.audit_id == audit_id))
    await session.execute(delete(AttackSurfaceNode).where(AttackSurfaceNode.audit_id == audit_id))
    await session.flush()

    # Load pages with forms
    pages_stmt = (
        select(DiscoveredPage)
        .where(DiscoveredPage.audit_id == audit_id)
        .order_by(DiscoveredPage.depth.asc())
    )
    pages = (await session.execute(pages_stmt)).scalars().all()

    # Load endpoints
    endpoints_stmt = (
        select(DiscoveredEndpoint)
        .where(DiscoveredEndpoint.audit_id == audit_id)
    )
    endpoints = (await session.execute(endpoints_stmt)).scalars().all()

    node_map: dict[str, AttackSurfaceNode] = {}  # key -> node
    nodes_created: list[AttackSurfaceNode] = []
    edges_created: list[AttackSurfaceEdge] = []

    # 1. Create Page Nodes
    for page in pages:
        node = AttackSurfaceNode(
            audit_id=audit_id,
            node_type="page",
            label=f"Page: {page.url}",
            reference_id=page.id,
            node_metadata={
                "url": page.url,
                "status_code": page.status_code,
                "title": page.title,
                "depth": page.depth,
                "is_login_page": page.is_login_page,
                "is_admin_page": page.is_admin_page,
            },
        )
        session.add(node)
        await session.flush()
        node_map[f"page_{page.id}"] = node
        nodes_created.append(node)

        # 2. Create Form and Input Nodes
        for form in page.forms:
            form_node = AttackSurfaceNode(
                audit_id=audit_id,
                node_type="form",
                label=f"Form: {form.method} {form.action}",
                reference_id=form.id,
                node_metadata={
                    "action": form.action,
                    "method": form.method,
                    "has_file_upload": form.has_file_upload,
                },
            )
            session.add(form_node)
            await session.flush()
            node_map[f"form_{form.id}"] = form_node
            nodes_created.append(form_node)

            # Edge: Page contains Form
            edge = AttackSurfaceEdge(
                audit_id=audit_id,
                source_node_id=node.id,
                target_node_id=form_node.id,
                relationship="contains",
            )
            session.add(edge)
            edges_created.append(edge)

            # Inputs
            for inp in form.inputs:
                input_node = AttackSurfaceNode(
                    audit_id=audit_id,
                    node_type="input",
                    label=f"Input: {inp.name} ({inp.input_type})",
                    reference_id=inp.id,
                    node_metadata={
                        "name": inp.name,
                        "type": inp.input_type,
                        "required": inp.is_required,
                    },
                )
                session.add(input_node)
                await session.flush()
                node_map[f"input_{inp.id}"] = input_node
                nodes_created.append(input_node)

                # Edge: Form contains Input
                input_edge = AttackSurfaceEdge(
                    audit_id=audit_id,
                    source_node_id=form_node.id,
                    target_node_id=input_node.id,
                    relationship="contains",
                )
                session.add(input_edge)
                edges_created.append(input_edge)

    # 3. Create Endpoint Nodes
    for ep in endpoints:
        ep_node = AttackSurfaceNode(
            audit_id=audit_id,
            node_type="endpoint",
            label=f"API: {ep.method} {ep.url}",
            reference_id=ep.id,
            node_metadata={
                "url": ep.url,
                "method": ep.method,
                "endpoint_type": ep.endpoint_type,
                "requires_auth": ep.requires_auth,
                "status_code": ep.status_code,
            },
        )
        session.add(ep_node)
        await session.flush()
        node_map[f"endpoint_{ep.id}"] = ep_node
        nodes_created.append(ep_node)

        # Parameters
        for param in ep.parameters:
            param_node = AttackSurfaceNode(
                audit_id=audit_id,
                node_type="parameter",
                label=f"Param: {param.name} ({param.location})",
                reference_id=param.id,
                node_metadata={
                    "name": param.name,
                    "location": param.location,
                    "sample_value": param.sample_value,
                },
            )
            session.add(param_node)
            await session.flush()
            nodes_created.append(param_node)

            param_edge = AttackSurfaceEdge(
                audit_id=audit_id,
                source_node_id=ep_node.id,
                target_node_id=param_node.id,
                relationship="accepts_parameter",
            )
            session.add(param_edge)
            edges_created.append(param_edge)

    await session.commit()
    logger.info(f"Graph generated for audit {audit_id}: {len(nodes_created)} nodes, {len(edges_created)} edges")

    return {
        "nodes_count": len(nodes_created),
        "edges_count": len(edges_created),
    }
