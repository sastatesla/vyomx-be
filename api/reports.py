import json
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import get_db_session
from backend.models.audit import Audit
from backend.models.asset import DiscoveredPage, DiscoveredEndpoint
from backend.models.finding import Finding
from backend.reports.generator import (
    generate_json_report,
    generate_markdown_report,
    generate_html_report,
)

router = APIRouter(prefix="/api/audits/{audit_id}/report", tags=["Reports"])


@router.get("")
async def get_audit_report(
    audit_id: str,
    format: str = Query("html", pattern="^(json|markdown|md|html|preview)$"),
    download: bool = Query(False),
    session: AsyncSession = Depends(get_db_session),
):
    """
    Generate and export a comprehensive penetration testing report in HTML, Markdown, or JSON.
    HTML opens directly in a clean, professional, white-background view suitable for reading and PDF printing.
    """
    audit = await session.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

    pages = (await session.execute(select(DiscoveredPage).where(DiscoveredPage.audit_id == audit_id))).scalars().all()
    endpoints = (await session.execute(select(DiscoveredEndpoint).where(DiscoveredEndpoint.audit_id == audit_id))).scalars().all()
    findings = (await session.execute(select(Finding).where(Finding.audit_id == audit_id))).scalars().all()

    # 1. HTML Report (Default / Open in new page)
    if format in ("html", "preview"):
        html_content = generate_html_report(audit, pages, endpoints, findings)
        headers = {}
        if download:
            headers["Content-Disposition"] = f'attachment; filename="audit_report_{audit_id[:8]}.html"'
        return Response(
            content=html_content,
            media_type="text/html; charset=utf-8",
            headers=headers if headers else None,
        )

    # 2. Markdown Report
    if format in ("markdown", "md"):
        md_content = generate_markdown_report(audit, pages, endpoints, findings)
        return Response(
            content=md_content,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="audit_report_{audit_id[:8]}.md"'},
        )

    # 3. JSON Report
    json_report = generate_json_report(audit, pages, endpoints, findings)
    if download:
        return Response(
            content=json.dumps(json_report, indent=2),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="audit_report_{audit_id[:8]}.json"'},
        )

    return json_report
