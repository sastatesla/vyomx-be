import asyncio
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, BackgroundTasks
from sqlalchemy import select, func, delete
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import get_db_session
from backend.models.audit import Audit, AuditScope
from backend.models.asset import DiscoveredPage, DiscoveredEndpoint
from backend.models.finding import Finding
from backend.schemas.audit import AuditCreateRequest, AuditResponse, AuditScopeResponse, AuditUpdateRequest, RerunTestsRequest
from backend.schemas.finding import FindingResponse, FindingEvidenceResponse
from backend.core.scope import ScopeValidator, ScopeViolationError
from backend.core.audit_runner import stop_audit_execution
from backend.agents.state import AuditState, TestPlan
from backend.agents.planner import generate_security_hypotheses, create_test_plans_from_hypotheses
from backend.agents.policy_gate import validate_test_plans
from backend.security_tests.base import TestExecutionResult
from backend.core.execution import generate_adaptive_followup_hypotheses
from backend.core.crawler import extract_entity_ids
from backend.core.event_bus import event_bus
from backend.worker import enqueue_recon_task, enqueue_testing_task

router = APIRouter(prefix="/api/audits", tags=["Audits"])


async def _serialize_audit(audit: Audit, session: AsyncSession) -> AuditResponse:
    # Query asset and finding counts
    pages_count = await session.scalar(
        select(func.count(DiscoveredPage.id)).where(DiscoveredPage.audit_id == audit.id)
    ) or 0
    endpoints_count = await session.scalar(
        select(func.count(DiscoveredEndpoint.id)).where(DiscoveredEndpoint.audit_id == audit.id)
    ) or 0
    findings_count = await session.scalar(
        select(func.count(Finding.id)).where(Finding.audit_id == audit.id)
    ) or 0

    scopes_resp = [
        AuditScopeResponse(
            id=s.id,
            scope_type=s.scope_type,
            value=s.value,
            include_subdomains=s.include_subdomains,
        )
        for s in audit.scopes
    ]

    return AuditResponse(
        id=audit.id,
        name=audit.name,
        target_url=audit.target_url,
        status=audit.status,
        current_stage=audit.current_stage,
        authorization_confirmed=audit.authorization_confirmed,
        active_testing_approved=audit.active_testing_approved,
        max_requests=audit.max_requests,
        requests_made=audit.requests_made,
        max_duration_seconds=audit.max_duration_seconds,
        rate_limit_rps=audit.rate_limit_rps,
        created_at=audit.created_at,
        updated_at=audit.updated_at,
        error_message=audit.error_message,
        pages_count=pages_count,
        endpoints_count=endpoints_count,
        findings_count=findings_count,
        scopes=scopes_resp,
        auth_headers=audit.auth_headers,
        auth_cookies=audit.auth_cookies,
        auth_headers_secondary=audit.auth_headers_secondary,
    )


@router.post("", response_model=AuditResponse, status_code=status.HTTP_201_CREATED)
async def create_audit(
    req: AuditCreateRequest,
    session: AsyncSession = Depends(get_db_session),
):
    """Create a new authorized penetration testing audit session."""
    if not req.authorization_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit user authorization confirmation is required.",
        )

    # Validate target URL and pre-flight scope
    try:
        scope_validator = ScopeValidator(
            target_url=req.target_url,
            authorized_domains=req.authorized_domains,
            allow_subdomains=req.allow_subdomains,
            allow_local_testing=req.allow_local_testing,
        )
        is_in_scope, reason = scope_validator.is_in_scope(req.target_url)
        if not is_in_scope:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Target URL fails scope/SSRF validation: {reason}",
            )
    except ScopeViolationError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    audit = Audit(
        target_url=req.target_url,
        name=req.name or "Security Audit",
        authorization_confirmed=req.authorization_confirmed,
        max_requests=req.max_requests,
        max_duration_seconds=req.max_duration_seconds,
        rate_limit_rps=req.rate_limit_rps,
        auth_headers=req.auth_headers,
        auth_cookies=req.auth_cookies,
        auth_headers_secondary=req.auth_headers_secondary,
    )
    session.add(audit)
    await session.flush()

    # Add default target scope
    base_scope = AuditScope(
        audit_id=audit.id,
        scope_type="domain",
        value=scope_validator.base_host,
        include_subdomains=req.allow_subdomains,
    )
    session.add(base_scope)

    # Add extra authorized scopes if any
    for domain in req.authorized_domains or []:
        if domain.lower() != scope_validator.base_host:
            extra_scope = AuditScope(
                audit_id=audit.id,
                scope_type="domain",
                value=domain.lower(),
                include_subdomains=req.allow_subdomains,
            )
            session.add(extra_scope)

    await session.commit()
    await session.refresh(audit)
    return await _serialize_audit(audit, session)



@router.get("", response_model=List[AuditResponse])
async def list_audits(session: AsyncSession = Depends(get_db_session)):
    """List all audit sessions."""
    stmt = select(Audit).order_by(Audit.created_at.desc())
    result = await session.execute(stmt)
    audits = result.scalars().all()
    return [await _serialize_audit(a, session) for a in audits]


@router.get("/{audit_id}", response_model=AuditResponse)
async def get_audit(audit_id: str, session: AsyncSession = Depends(get_db_session)):
    """Retrieve status and asset counters for a specific audit."""
    audit = await session.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")
    return await _serialize_audit(audit, session)


@router.patch("/{audit_id}", response_model=AuditResponse)
async def update_audit(
    audit_id: str,
    req: AuditUpdateRequest,
    session: AsyncSession = Depends(get_db_session),
):
    """Update an audit session's configuration, metadata, or auth credentials."""
    audit = await session.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

    if req.name is not None and req.name.strip():
        audit.name = req.name.strip()
    if req.target_url is not None and req.target_url.strip():
        # Validate scope if target URL changed
        scope_validator = ScopeValidator(req.target_url.strip(), allow_local_testing=True)
        is_in_scope, reason = scope_validator.is_in_scope(req.target_url.strip())
        if not is_in_scope:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Target URL fails scope validation: {reason}",
            )
        audit.target_url = req.target_url.strip()
    if req.max_requests is not None:
        audit.max_requests = req.max_requests
    if req.auth_headers is not None:
        audit.auth_headers = req.auth_headers.strip() or None
    if req.auth_cookies is not None:
        audit.auth_cookies = req.auth_cookies.strip() or None
    if req.auth_headers_secondary is not None:
        audit.auth_headers_secondary = req.auth_headers_secondary.strip() or None

    await session.commit()
    await session.refresh(audit)
    return await _serialize_audit(audit, session)



@router.delete("/{audit_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_audit(audit_id: str, session: AsyncSession = Depends(get_db_session)):
    """Delete an audit session and all cascading assets and findings."""
    audit = await session.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

    # If audit is currently running, stop it first
    if audit.status in ("recon_running", "testing_running"):
        stop_audit_execution(audit_id)

    await session.delete(audit)
    await session.commit()
    return None


@router.post("/{audit_id}/start-recon", response_model=AuditResponse)
async def start_reconnaissance(
    audit_id: str,
    background_tasks: BackgroundTasks,
    allow_local_testing: bool = False,
    session: AsyncSession = Depends(get_db_session),
):
    """Launch asynchronous, non-blocking reconnaissance (fire-and-forget)."""
    audit = await session.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

    if audit.status == "recon_running":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Reconnaissance is already running")

    audit.status = "recon_running"
    audit.current_stage = "reconnaissance"
    await session.commit()

    # Launch background task (ARQ worker when Redis configured, else in-process)
    await enqueue_recon_task(background_tasks, audit_id, allow_local_testing)

    await session.refresh(audit)
    return await _serialize_audit(audit, session)



@router.post("/{audit_id}/stop", response_model=AuditResponse)
async def stop_audit(audit_id: str, session: AsyncSession = Depends(get_db_session)):
    """Halt active background tasks for an audit."""
    audit = await session.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

    stop_audit_execution(audit_id)
    audit.status = "stopped"
    audit.current_stage = "stopped"
    await session.commit()
    await session.refresh(audit)
    return await _serialize_audit(audit, session)



@router.post("/{audit_id}/rerun", response_model=AuditResponse)
async def rerun_audit(
    audit_id: str,
    background_tasks: BackgroundTasks,
    clear_previous: bool = True,
    allow_local_testing: bool = False,
    session: AsyncSession = Depends(get_db_session),
):
    """Re-run an audit session from scratch, resetting status and launching background reconnaissance."""
    audit = await session.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

    # Halt any active processes
    stop_audit_execution(audit_id)

    if clear_previous:
        await session.execute(delete(Finding).where(Finding.audit_id == audit_id))
        await session.execute(delete(DiscoveredEndpoint).where(DiscoveredEndpoint.audit_id == audit_id))
        await session.execute(delete(DiscoveredPage).where(DiscoveredPage.audit_id == audit_id))

    audit.requests_made = 0
    audit.status = "recon_running"
    audit.current_stage = "reconnaissance"
    audit.error_message = None
    audit.active_testing_approved = False
    await session.commit()

    # Launch reconnaissance background task
    await enqueue_recon_task(background_tasks, audit_id, allow_local_testing)

    await session.refresh(audit)
    return await _serialize_audit(audit, session)



@router.post("/{audit_id}/plan-tests")
async def plan_audit_tests(
    audit_id: str,
    allow_local_testing: bool = False,
    session: AsyncSession = Depends(get_db_session),
):
    """Run AI hypothesis generation and policy-validated test planning."""
    audit = await session.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

    # Load discovered assets
    pages = (await session.execute(select(DiscoveredPage).where(DiscoveredPage.audit_id == audit_id))).scalars().all()
    endpoints = (await session.execute(select(DiscoveredEndpoint).where(DiscoveredEndpoint.audit_id == audit_id))).scalars().all()

    audit_state: AuditState = {
        "audit_id": audit_id,
        "target_url": audit.target_url,
        "authorized_domains": [s.value for s in audit.scopes if s.scope_type == "domain"],
        "allow_subdomains": any(s.include_subdomains for s in audit.scopes),
        "allow_local_testing": allow_local_testing,
        "auth_headers_secondary": audit.auth_headers_secondary,
        "test_categories": ["xss", "sqli", "idor", "auth", "cors", "headers", "cookies", "devops", "storage", "pii", "secrets", "rbac", "remote_access", "db_security", "exposed_files"],
        "max_requests": audit.max_requests,
        "requests_used": audit.requests_made,
        "max_duration_seconds": audit.max_duration_seconds,
        "start_time": 0.0,
        "discovered_pages": [
            {
                "url": p.url,
                "title": p.title,
                "is_login_page": p.is_login_page,
                "forms": [{"action": f.action, "method": f.method, "inputs": [{"name": i.name, "type": i.input_type} for i in f.inputs]} for f in p.forms],
            }
            for p in pages
        ],
        "discovered_endpoints": [
            {"url": ep.url, "method": ep.method, "endpoint_type": ep.endpoint_type, "requires_auth": ep.requires_auth}
            for ep in endpoints
        ],
        "discovered_forms": [],
        "messages": [],
        "hypotheses": [],
        "test_plans": [],
        "investigation_iteration": 0,
        "max_investigation_iterations": 5,
        "test_results": [],
        "findings": [],
        "attack_paths": [],
        "current_stage": "planning",
        "active_testing_approved": False,
        "stop_requested": False,
        "error": None,
    }

    # Generate hypotheses
    batch = await generate_security_hypotheses(audit_state)
    plans = create_test_plans_from_hypotheses(batch.hypotheses)
    gate_res = validate_test_plans(plans, audit_state)

    audit.current_stage = "tests_planned"
    await session.commit()

    return {
        "hypotheses": [h.model_dump() for h in batch.hypotheses],
        "approved_plans": [p.model_dump() for p in gate_res.approved_plans],
        "rejected_plans": [{"plan": p.model_dump(), "reason": r} for p, r in gate_res.rejected_plans],
        "summary": batch.reasoning_summary,
    }


@router.post("/{audit_id}/start-testing", response_model=AuditResponse)
async def start_testing(
    audit_id: str,
    background_tasks: BackgroundTasks,
    allow_local_testing: bool = False,
    session: AsyncSession = Depends(get_db_session),
):
    """Launch autonomous penetration testing in the background (fire-and-forget)."""
    audit = await session.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

    pages = (await session.execute(select(DiscoveredPage).where(DiscoveredPage.audit_id == audit_id))).scalars().all()
    endpoints = (await session.execute(select(DiscoveredEndpoint).where(DiscoveredEndpoint.audit_id == audit_id))).scalars().all()

    audit_state: AuditState = {
        "audit_id": audit_id,
        "target_url": audit.target_url,
        "authorized_domains": [s.value for s in audit.scopes if s.scope_type == "domain"],
        "allow_subdomains": any(s.include_subdomains for s in audit.scopes),
        "allow_local_testing": allow_local_testing,
        "auth_headers_secondary": audit.auth_headers_secondary,
        "test_categories": ["xss", "sqli", "idor", "auth", "cors", "headers", "cookies", "devops", "storage", "pii", "secrets", "rbac", "remote_access", "db_security", "exposed_files"],
        "max_requests": audit.max_requests,
        "requests_used": audit.requests_made,
        "max_duration_seconds": audit.max_duration_seconds,
        "start_time": 0.0,
        "discovered_pages": [
            {
                "url": p.url,
                "title": p.title,
                "is_login_page": p.is_login_page,
                "forms": [{"action": f.action, "method": f.method, "inputs": [{"name": i.name, "type": i.input_type} for i in f.inputs]} for f in p.forms],
            }
            for p in pages
        ],
        "discovered_endpoints": [
            {"url": ep.url, "method": ep.method, "endpoint_type": ep.endpoint_type, "requires_auth": ep.requires_auth}
            for ep in endpoints
        ],
        "discovered_forms": [],
        "messages": [],
        "hypotheses": [],
        "test_plans": [],
        "investigation_iteration": 0,
        "max_investigation_iterations": 5,
        "test_results": [],
        "findings": [],
        "attack_paths": [],
        "current_stage": "testing",
        "active_testing_approved": True,
        "stop_requested": False,
        "error": None,
    }

    batch = await generate_security_hypotheses(audit_state)
    plans = create_test_plans_from_hypotheses(batch.hypotheses)
    gate_res = validate_test_plans(plans, audit_state)

    audit.status = "testing_running"
    audit.active_testing_approved = True
    audit.current_stage = "penetration_testing"
    await session.commit()

    # Launch background test execution
    await enqueue_testing_task(
        background_tasks,
        audit_id,
        gate_res.approved_plans,
        allow_local_testing,
    )

    await session.refresh(audit)
    return await _serialize_audit(audit, session)



@router.post("/{audit_id}/rerun-tests", response_model=AuditResponse)
async def rerun_tests(
    audit_id: str,
    background_tasks: BackgroundTasks,
    payload: Optional[RerunTestsRequest] = None,
    allow_local_testing: bool = False,
    session: AsyncSession = Depends(get_db_session),
):
    """Selectively re-run security tests on discovered attack surface with category filter options."""
    audit = await session.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

    stop_audit_execution(audit_id)

    clear_findings = payload.clear_previous_findings if payload else True
    if clear_findings:
        await session.execute(delete(Finding).where(Finding.audit_id == audit_id))
        await session.commit()

    pages = (await session.execute(select(DiscoveredPage).where(DiscoveredPage.audit_id == audit_id))).scalars().all()
    endpoints = (await session.execute(select(DiscoveredEndpoint).where(DiscoveredEndpoint.audit_id == audit_id))).scalars().all()

    all_categories = [
        "xss", "sqli", "idor", "auth", "cors", "headers", "cookies", "devops",
        "storage", "pii", "secrets", "rbac", "remote_access", "db_security",
        "exposed_files", "ai", "injection"
    ]
    configured_categories = payload.selected_categories if payload and payload.selected_categories else all_categories

    audit_state: AuditState = {
        "audit_id": audit_id,
        "target_url": audit.target_url,
        "authorized_domains": [s.value for s in audit.scopes if s.scope_type == "domain"],
        "allow_subdomains": any(s.include_subdomains for s in audit.scopes),
        "allow_local_testing": allow_local_testing,
        "auth_headers_secondary": audit.auth_headers_secondary,
        "test_categories": configured_categories,
        "max_requests": audit.max_requests,
        "requests_used": audit.requests_made,
        "max_duration_seconds": audit.max_duration_seconds,
        "start_time": 0.0,
        "discovered_pages": [
            {
                "url": p.url,
                "title": p.title,
                "is_login_page": p.is_login_page,
                "forms": [{"action": f.action, "method": f.method, "inputs": [{"name": i.name, "type": i.input_type} for i in f.inputs]} for f in p.forms],
            }
            for p in pages
        ],
        "discovered_endpoints": [
            {"url": ep.url, "method": ep.method, "endpoint_type": ep.endpoint_type, "requires_auth": ep.requires_auth}
            for ep in endpoints
        ],
        "discovered_forms": [],
        "messages": [],
        "hypotheses": [],
        "test_plans": [],
        "investigation_iteration": 0,
        "max_investigation_iterations": 5,
        "test_results": [],
        "findings": [],
        "attack_paths": [],
        "current_stage": "testing",
        "active_testing_approved": True,
        "stop_requested": False,
        "error": None,
    }

    batch = await generate_security_hypotheses(audit_state)
    plans = create_test_plans_from_hypotheses(batch.hypotheses)

    # Filter plans by selected categories or specific test IDs if requested
    if payload:
        if payload.selected_categories:
            cat_set = set(payload.selected_categories)
            plans = [
                p for p in plans
                if p.parameters.get("category") in cat_set
                or any(c in p.test_id for c in cat_set)
                or p.test_id.split(".")[0] in cat_set
            ]
        if payload.selected_test_ids:
            id_set = set(payload.selected_test_ids)
            plans = [p for p in plans if p.test_id in id_set]

    gate_res = validate_test_plans(plans, audit_state)

    audit.status = "testing_running"
    audit.active_testing_approved = True
    audit.current_stage = "penetration_testing"
    await session.commit()

    await enqueue_testing_task(
        background_tasks,
        audit_id,
        gate_res.approved_plans,
        allow_local_testing,
    )

    await session.refresh(audit)
    return await _serialize_audit(audit, session)


@router.post("/{audit_id}/resume-tests", response_model=AuditResponse)
async def resume_tests(
    audit_id: str,
    background_tasks: BackgroundTasks,
    allow_local_testing: bool = False,
    session: AsyncSession = Depends(get_db_session),
):
    """Resume execution directly from the failed wave without re-running the entire audit or clearing findings."""
    audit = await session.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

    stop_audit_execution(audit_id)

    # 1. Fetch existing confirmed findings
    existing_findings = (await session.execute(
        select(Finding).where(Finding.audit_id == audit_id)
    )).scalars().all()

    # 2. Extract discovered entity IDs across target, headers, cookies, pages, endpoints, and existing findings
    pages = (await session.execute(select(DiscoveredPage).where(DiscoveredPage.audit_id == audit_id))).scalars().all()
    endpoints = (await session.execute(select(DiscoveredEndpoint).where(DiscoveredEndpoint.audit_id == audit_id))).scalars().all()

    discovered_ids = set()
    discovered_ids.update(extract_entity_ids(audit.target_url))
    discovered_ids.update(extract_entity_ids(audit.auth_headers))
    discovered_ids.update(extract_entity_ids(audit.auth_cookies))
    for p in pages:
        discovered_ids.update(extract_entity_ids(p.url))
    for ep in endpoints:
        discovered_ids.update(extract_entity_ids(ep.url))
    for f in existing_findings:
        discovered_ids.update(extract_entity_ids(f.affected_url))
        discovered_ids.update(extract_entity_ids(f.description))

    shared_context = {
        "discovered_ids": list(discovered_ids),
        "leaked_secrets": [],
    }

    # 3. Convert existing findings to TestExecutionResult objects
    prior_results = []
    for f in existing_findings:
        t_id = "api.auth_bypass" if "auth" in f.title.lower() else "api.idor_bola" if "idor" in f.title.lower() or "bola" in f.title.lower() else f.category
        prior_results.append(
            TestExecutionResult(
                test_id=t_id,
                status="confirmed",
                severity=f.severity,
                confidence=f.confidence,
                title=f.title,
                description=f.description or "",
                affected_url=f.affected_url,
                observations=[f.description or ""],
            )
        )

    # 4. Formulate targeted follow-up hypotheses directly from existing findings
    followup_hypotheses = generate_adaptive_followup_hypotheses(
        target_url=audit.target_url,
        recent_findings=prior_results,
        shared_context=shared_context,
        iteration=2,
    )

    plans = []
    if followup_hypotheses:
        plans = create_test_plans_from_hypotheses(followup_hypotheses)

    # If no follow-ups could be derived, fallback to standard plan formulation from endpoints
    if not plans:
        audit_state: AuditState = {
            "audit_id": audit_id,
            "target_url": audit.target_url,
            "authorized_domains": [s.value for s in audit.scopes if s.scope_type == "domain"],
            "allow_subdomains": any(s.include_subdomains for s in audit.scopes),
            "allow_local_testing": allow_local_testing,
            "auth_headers_secondary": audit.auth_headers_secondary,
            "test_categories": ["auth", "idor", "injection", "ai", "rbac", "exposure"],
            "max_requests": audit.max_requests,
            "requests_used": audit.requests_made,
            "max_duration_seconds": audit.max_duration_seconds,
            "start_time": 0.0,
            "discovered_pages": [{"url": p.url, "title": p.title, "is_login_page": p.is_login_page, "forms": []} for p in pages],
            "discovered_endpoints": [{"url": ep.url, "method": ep.method, "endpoint_type": ep.endpoint_type, "requires_auth": ep.requires_auth} for ep in endpoints],
            "discovered_forms": [],
            "messages": [],
            "hypotheses": [],
            "test_plans": [],
            "investigation_iteration": 1,
            "max_investigation_iterations": 5,
            "test_results": [],
            "findings": [],
            "attack_paths": [],
            "current_stage": "testing",
            "active_testing_approved": True,
            "stop_requested": False,
            "error": None,
        }
        batch = await generate_security_hypotheses(audit_state)
        plans = create_test_plans_from_hypotheses(batch.hypotheses)

    audit_state_gate: AuditState = {
        "audit_id": audit_id,
        "target_url": audit.target_url,
        "authorized_domains": [s.value for s in audit.scopes if s.scope_type == "domain"],
        "allow_subdomains": any(s.include_subdomains for s in audit.scopes),
        "allow_local_testing": allow_local_testing,
        "max_requests": audit.max_requests,
        "requests_used": audit.requests_made,
    }
    gate_res = validate_test_plans(plans, audit_state_gate)

    audit.status = "testing_running"
    audit.active_testing_approved = True
    audit.current_stage = "penetration_testing"
    await session.commit()

    await event_bus.broadcast(
        audit_id,
        "stage_started",
        f"RESUMING WAVE EXECUTION: Retrying directly from failed wave with {len(gate_res.approved_plans)} targeted deep-dive plans. {len(existing_findings)} previously confirmed findings preserved.",
        {"resumed": True, "plans_count": len(gate_res.approved_plans), "findings_preserved": len(existing_findings)},
    )

    await enqueue_testing_task(
        background_tasks,
        audit_id,
        gate_res.approved_plans,
        allow_local_testing,
    )

    await session.refresh(audit)
    return await _serialize_audit(audit, session)


@router.get("", response_model=List[AuditResponse])
async def list_audits(session: AsyncSession = Depends(get_db_session)):
    """List all audit sessions."""
    stmt = select(Audit).order_by(Audit.created_at.desc())
    result = await session.execute(stmt)
    audits = result.scalars().all()
    return [await _serialize_audit(a, session) for a in audits]


@router.get("/{audit_id}", response_model=AuditResponse)
async def get_audit(audit_id: str, session: AsyncSession = Depends(get_db_session)):
    """Retrieve status and asset counters for a specific audit."""
    audit = await session.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")
    return await _serialize_audit(audit, session)


@router.patch("/{audit_id}", response_model=AuditResponse)
async def update_audit(
    audit_id: str,
    req: AuditUpdateRequest,
    session: AsyncSession = Depends(get_db_session),
):
    """Update an audit session's configuration, metadata, or auth credentials."""
    audit = await session.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

    if req.name is not None and req.name.strip():
        audit.name = req.name.strip()
    if req.target_url is not None and req.target_url.strip():
        # Validate scope if target URL changed
        scope_validator = ScopeValidator(req.target_url.strip(), allow_local_testing=True)
        is_in_scope, reason = scope_validator.is_in_scope(req.target_url.strip())
        if not is_in_scope:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Target URL fails scope validation: {reason}",
            )
        audit.target_url = req.target_url.strip()
    if req.max_requests is not None:
        audit.max_requests = req.max_requests
    if req.auth_headers is not None:
        audit.auth_headers = req.auth_headers.strip() or None
    if req.auth_cookies is not None:
        audit.auth_cookies = req.auth_cookies.strip() or None
    if req.auth_headers_secondary is not None:
        audit.auth_headers_secondary = req.auth_headers_secondary.strip() or None

    await session.commit()
    await session.refresh(audit)
    return await _serialize_audit(audit, session)


@router.get("/{audit_id}/findings", response_model=List[FindingResponse])
async def list_audit_findings(audit_id: str, session: AsyncSession = Depends(get_db_session)):
    """List all confirmed security findings and vulnerabilities for an audit."""
    stmt = (
        select(Finding)
        .where(Finding.audit_id == audit_id)
        .order_by(Finding.created_at.desc())
    )
    result = await session.execute(stmt)
    findings = result.scalars().all()

    return [
        FindingResponse(
            id=f.id,
            audit_id=f.audit_id,
            title=f.title,
            category=f.category,
            severity=f.severity,
            confidence=f.confidence,
            status=f.status,
            description=f.description,
            remediation=f.remediation,
            affected_url=f.affected_url,
            created_at=f.created_at,
            evidences=[
                FindingEvidenceResponse(
                    id=ev.id,
                    test_id=ev.test_id,
                    request_method=ev.request_method,
                    request_url=ev.request_url,
                    actual_observation=ev.actual_observation,
                    validation_outcome=ev.validation_outcome,
                )
                for ev in f.evidences
            ],
        )
        for f in findings
    ]
