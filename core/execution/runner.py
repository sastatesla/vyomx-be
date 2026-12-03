"""Main background test execution loop with multi-wave adaptive reasoning."""

import asyncio
import json
import logging
import random
from typing import Any, Dict, List, Set, Tuple

import httpx
from sqlalchemy import select

from backend.agents.state import TestPlan
from backend.config import settings
from backend.core.crawler import extract_entity_ids, parse_auth_cookies, parse_auth_headers
from backend.core.event_bus import event_bus
from backend.core.execution.intelligence import correlate_test_intelligence, harvest_confirmed_ids
from backend.core.execution.rate_limiter import AuditRateLimiter, RateLimitedClient
from backend.core.execution.wave_manager import decide_wave_test_plans
from backend.database import async_session_factory
from backend.models.asset import DiscoveredEndpoint, DiscoveredPage
from backend.models.audit import Audit
from backend.models.finding import Finding, FindingEvidence
from backend.security_tests.base import SecurityTest, TestContext, TestExecutionResult
from backend.security_tests.registry import registry

logger = logging.getLogger(__name__)


async def _persist_confirmed_finding(
    audit_id: str,
    test_instance: SecurityTest,
    test_res: TestExecutionResult,
) -> None:
    """Persist a confirmed finding and its evidence to the database."""
    async with async_session_factory() as session:
        finding = Finding(
            audit_id=audit_id,
            title=test_res.title,
            category=test_instance.metadata.category,
            severity=test_res.severity,
            confidence=test_res.confidence,
            status="confirmed",
            description=test_res.description,
            remediation=test_res.remediation,
            affected_url=test_res.affected_url,
        )
        session.add(finding)
        await session.flush()

        raw_excerpt = None
        if test_res.evidence:
            try:
                raw_excerpt = json.dumps(test_res.evidence)
            except Exception:
                pass

        evidence = FindingEvidence(
            finding_id=finding.id,
            test_id=test_res.test_id,
            request_method="GET",
            request_url=test_res.affected_url,
            hypothesis=test_res.title,
            expected_behavior=test_instance.metadata.description,
            actual_observation="; ".join(test_res.observations),
            response_excerpt=raw_excerpt,
            validation_outcome="confirmed",
        )
        session.add(evidence)
        await session.commit()


async def execute_test_plans_background(
    audit_id: str,
    plans: List[TestPlan],
    allow_local_testing: bool = False,
) -> List[TestExecutionResult]:
    """
    Execute policy-approved security test plans asynchronously using a unified,
    non-deterministic multi-wave decision loop.
    """
    all_results: List[TestExecutionResult] = []
    auth_headers_str = None
    auth_cookies_str = None
    auth_headers_secondary_str = None
    target_url = "http://localhost"
    rate_limit_rps = float(settings.DEFAULT_RATE_LIMIT_RPS)
    discovered_ids: Set[str] = set()
    executed_probes: Set[Tuple[str, str]] = set()

    try:
        async with async_session_factory() as session:
            audit = await session.get(Audit, audit_id)
            if not audit:
                return all_results

            auth_headers_str = audit.auth_headers
            auth_cookies_str = audit.auth_cookies
            auth_headers_secondary_str = audit.auth_headers_secondary
            target_url = audit.target_url
            if getattr(audit, "rate_limit_rps", None):
                rate_limit_rps = float(audit.rate_limit_rps)

            discovered_ids.update(extract_entity_ids(target_url))
            discovered_ids.update(extract_entity_ids(auth_headers_str))
            discovered_ids.update(extract_entity_ids(auth_cookies_str))

            pages = (await session.execute(select(DiscoveredPage).where(DiscoveredPage.audit_id == audit_id))).scalars().all()
            for p in pages:
                discovered_ids.update(extract_entity_ids(p.url))

            endpoints = (await session.execute(select(DiscoveredEndpoint).where(DiscoveredEndpoint.audit_id == audit_id))).scalars().all()
            for ep in endpoints:
                discovered_ids.update(extract_entity_ids(ep.url))

            existing_findings = (await session.execute(select(Finding).where(Finding.audit_id == audit_id))).scalars().all()
            for f in existing_findings:
                f_test_id = (
                    "api.auth_bypass"
                    if "auth" in f.title.lower()
                    else "api.idor_bola"
                    if "idor" in f.title.lower() or "bola" in f.title.lower()
                    else f.category
                )
                all_results.append(
                    TestExecutionResult(
                        test_id=f_test_id,
                        status="confirmed",
                        severity=f.severity,
                        confidence=f.confidence,
                        title=f.title,
                        description=f.description or "",
                        affected_url=f.affected_url,
                        observations=[f.description or ""],
                    )
                )
                executed_probes.add((f_test_id, f.affected_url))
                discovered_ids.update(extract_entity_ids(f.affected_url))

            audit.status = "testing_running"
            audit.current_stage = "penetration_testing"
            await session.commit()

            await event_bus.broadcast(
                audit_id,
                "testing_started",
                f"Autonomous penetration testing commenced: Unified decision loop initialized with {len(discovered_ids)} entity IDs across the attack surface.",
                {
                    "seed_plans_count": len(plans),
                    "discovered_entity_ids": list(discovered_ids)[:5],
                    "existing_findings_count": len(existing_findings),
                },
            )

        custom_headers = parse_auth_headers(auth_headers_str)
        all_headers = {"User-Agent": "AgenticPentestPlatform/0.1 (Adaptive-Penetration-Testing)"}
        all_headers.update(custom_headers)

        cookie_list = parse_auth_cookies(auth_cookies_str, target_url)
        cookie_dict = {c["name"]: c["value"] for c in cookie_list if "name" in c and "value" in c}

        if cookie_list and "Cookie" not in all_headers and "cookie" not in all_headers:
            all_headers["Cookie"] = "; ".join(f"{c['name']}={c['value']}" for c in cookie_list)

        for c in cookie_list:
            if c.get("name") and c["name"] not in all_headers:
                all_headers[c["name"]] = c["value"]
            if c.get("name") == "x-auth-tk" and "Authorization" not in all_headers:
                all_headers["Authorization"] = f"Bearer {c['value']}"

        shared_context: Dict[str, Any] = {
            "discovered_ids": list(discovered_ids),
            "leaked_secrets": [],
            "discovered_routes": [],
        }

        max_waves = 5
        current_iteration = 1
        consecutive_quiescent_waves = 0
        wave_plans: List[TestPlan] = []
        rate_limiter = AuditRateLimiter(max_rate_rps=rate_limit_rps)

        async with httpx.AsyncClient(
            verify=False,
            follow_redirects=True,
            headers=all_headers,
            cookies=cookie_dict if cookie_dict else None,
        ) as raw_client:
            client = RateLimitedClient(raw_client, rate_limiter)

            while current_iteration <= max_waves:
                async with async_session_factory() as session:
                    curr_audit = await session.get(Audit, audit_id)
                    if not curr_audit or curr_audit.status in ("stopped", "completed", "error"):
                        logger.info(
                            "Audit %s status is %s; stopping test loop.",
                            audit_id,
                            curr_audit.status if curr_audit else "None",
                        )
                        break

                wave_plans, reasoning_summary = await decide_wave_test_plans(
                    audit_id=audit_id,
                    target_url=target_url,
                    all_results=all_results,
                    shared_context=shared_context,
                    executed_probes=executed_probes,
                    iteration=current_iteration,
                    seed_plans=plans if current_iteration == 1 else None,
                    allow_local_testing=allow_local_testing,
                )

                if not wave_plans:
                    await event_bus.broadcast(
                        audit_id,
                        "stage_started",
                        f"AUTONOMOUS COMPLETION: Attack surface exhausted at Wave {current_iteration}. No further unprobed attack vectors or actionable leads remain.",
                        {"wave": current_iteration, "reason": "surface_exhausted"},
                    )
                    break

                await event_bus.broadcast(
                    audit_id,
                    "stage_started",
                    f"WAVE {current_iteration} :: {reasoning_summary}",
                    {"wave": current_iteration, "plans_count": len(wave_plans)},
                )

                wave_results: List[TestExecutionResult] = []

                for plan in wave_plans:
                    async with async_session_factory() as session:
                        chk_audit = await session.get(Audit, audit_id)
                        if chk_audit and chk_audit.status in ("stopped", "error"):
                            logger.info("Audit %s stopped mid-wave.", audit_id)
                            return all_results

                    executed_probes.add((plan.test_id, plan.target_url))

                    test_instance = registry.get(plan.test_id)
                    if not test_instance:
                        continue

                    await event_bus.broadcast(
                        audit_id,
                        "test_executing",
                        f"Executing [{plan.test_id}] against {plan.target_url}",
                        {"test_id": plan.test_id, "target_url": plan.target_url, "wave": current_iteration},
                    )

                    params = dict(plan.parameters)
                    params["discovered_ids"] = shared_context["discovered_ids"]
                    if auth_headers_secondary_str:
                        params["auth_headers_secondary"] = auth_headers_secondary_str

                    context = TestContext(
                        audit_id=audit_id,
                        target_url=plan.target_url,
                        parameters=params,
                        allow_local_testing=allow_local_testing,
                        http_timeout=float(plan.timeout_seconds),
                    )

                    test_res = await test_instance.run(context, client)  # type: ignore[arg-type]
                    wave_results.append(test_res)
                    all_results.append(test_res)

                    await correlate_test_intelligence(
                        audit_id=audit_id,
                        test_id=plan.test_id,
                        test_res=test_res,
                        client=raw_client,
                        custom_headers=custom_headers,
                        shared_context=shared_context,
                    )

                    if test_res.status == "confirmed":
                        harvest_confirmed_ids(test_res, shared_context)
                        await event_bus.broadcast(
                            audit_id,
                            "finding_discovered",
                            f"VULNERABILITY CONFIRMED: [{test_res.severity.upper()}] {test_res.title} at {test_res.affected_url}",
                            {
                                "severity": test_res.severity,
                                "title": test_res.title,
                                "url": test_res.affected_url,
                            },
                        )
                        await _persist_confirmed_finding(audit_id, test_instance, test_res)

                    await asyncio.sleep(random.uniform(0.08, 0.18))

                confirmed_in_wave = [r for r in wave_results if r.status == "confirmed"]
                if confirmed_in_wave:
                    consecutive_quiescent_waves = 0
                    if current_iteration < max_waves:
                        await event_bus.broadcast(
                            audit_id,
                            "stage_started",
                            f"DECISION REASONING: Wave {current_iteration} confirmed {len(confirmed_in_wave)} vulnerabilities. Analyzing findings to formulate next wave...",
                            {"wave": current_iteration, "findings_count": len(confirmed_in_wave)},
                        )
                else:
                    consecutive_quiescent_waves += 1
                    if consecutive_quiescent_waves >= 2:
                        await event_bus.broadcast(
                            audit_id,
                            "stage_started",
                            f"ADAPTIVE DECISION: Surface exhausted after {current_iteration} waves with no new vulnerabilities discovered. Concluding testing.",
                            {"wave": current_iteration},
                        )
                        break

                current_iteration += 1

        async with async_session_factory() as session:
            audit = await session.get(Audit, audit_id)
            if audit and audit.status not in ("stopped", "error"):
                audit.status = "completed"
                audit.current_stage = "audit_completed"
                audit.requests_made += sum(r.requests_made for r in all_results)
                await session.commit()

            confirmed_count = sum(1 for r in all_results if r.status == "confirmed")
            critical_count = sum(1 for r in all_results if r.status == "confirmed" and r.severity == "critical")
            high_count = sum(1 for r in all_results if r.status == "confirmed" and r.severity == "high")

            waves_run = min(current_iteration - 1 if not wave_plans else current_iteration, max_waves)
            waves_run = max(1, waves_run)

            await event_bus.broadcast(
                audit_id,
                "testing_completed",
                f"Autonomous penetration testing completed! {confirmed_count} vulnerabilities confirmed ({critical_count} Critical, {high_count} High) across {waves_run} adaptive decision waves and {len(all_results)} tests.",
                {
                    "waves_executed": waves_run,
                    "tests_run": len(all_results),
                    "confirmed_findings": confirmed_count,
                    "critical": critical_count,
                    "high": high_count,
                },
            )
    except Exception as e:
        logger.exception("Unexpected error in execute_test_plans_background for audit %s: %s", audit_id, e)
        await event_bus.broadcast(
            audit_id,
            "error",
            f"Testing pipeline encountered an error: {str(e)}",
            {"error": str(e)},
        )
        async with async_session_factory() as session:
            audit = await session.get(Audit, audit_id)
            if audit:
                audit.status = "error"
                audit.current_stage = "error"
                await session.commit()

    return all_results
