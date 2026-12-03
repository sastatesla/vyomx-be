from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import get_db_session
from backend.models.asset import DiscoveredPage, DiscoveredEndpoint
from backend.schemas.asset import (
    DiscoveredPageResponse,
    DiscoveredFormResponse,
    FormInputResponse,
    DiscoveredEndpointResponse,
    EndpointParameterResponse,
)

router = APIRouter(prefix="/api/audits/{audit_id}", tags=["Assets"])


@router.get("/pages", response_model=List[DiscoveredPageResponse])
async def list_discovered_pages(audit_id: str, session: AsyncSession = Depends(get_db_session)):
    """List all web pages and forms discovered during reconnaissance."""
    stmt = (
        select(DiscoveredPage)
        .where(DiscoveredPage.audit_id == audit_id)
        .order_by(DiscoveredPage.created_at.asc())
    )
    result = await session.execute(stmt)
    pages = result.scalars().all()

    response: List[DiscoveredPageResponse] = []
    for p in pages:
        forms_resp = [
            DiscoveredFormResponse(
                id=f.id,
                action=f.action,
                method=f.method,
                enctype=f.enctype,
                has_file_upload=f.has_file_upload,
                inputs=[
                    FormInputResponse(
                        id=i.id,
                        name=i.name,
                        input_type=i.input_type,
                        value=i.value,
                        is_required=i.is_required,
                    )
                    for i in f.inputs
                ],
            )
            for f in p.forms
        ]

        response.append(
            DiscoveredPageResponse(
                id=p.id,
                url=p.url,
                status_code=p.status_code,
                title=p.title,
                depth=p.depth,
                is_login_page=p.is_login_page,
                is_admin_page=p.is_admin_page,
                has_forms=p.has_forms,
                created_at=p.created_at,
                forms=forms_resp,
            )
        )

    return response


@router.get("/endpoints", response_model=List[DiscoveredEndpointResponse])
async def list_discovered_endpoints(audit_id: str, session: AsyncSession = Depends(get_db_session)):
    """List all API endpoints discovered during reconnaissance."""
    stmt = (
        select(DiscoveredEndpoint)
        .where(DiscoveredEndpoint.audit_id == audit_id)
        .order_by(DiscoveredEndpoint.created_at.asc())
    )
    result = await session.execute(stmt)
    endpoints = result.scalars().all()

    return [
        DiscoveredEndpointResponse(
            id=ep.id,
            url=ep.url,
            method=ep.method,
            endpoint_type=ep.endpoint_type,
            status_code=ep.status_code,
            requires_auth=ep.requires_auth,
            content_type=ep.content_type,
            created_at=ep.created_at,
            parameters=[
                EndpointParameterResponse(
                    id=param.id,
                    name=param.name,
                    location=param.location,
                    sample_value=param.sample_value,
                )
                for param in ep.parameters
            ],
        )
        for ep in endpoints
    ]
