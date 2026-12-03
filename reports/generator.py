import html
import json
import re
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from backend.models.audit import Audit
from backend.models.asset import DiscoveredPage, DiscoveredEndpoint
from backend.models.finding import Finding


OWASP_CATEGORY_MAP = {
    "auth": "OWASP API2:2023 - Broken Authentication / Verb Tampering",
    "idor": "OWASP API1:2023 - Broken Object Level Authorization (IDOR/BOLA)",
    "injection": "OWASP API8:2023 - Injection (NoSQL / SQL / Command)",
    "ai": "OWASP Top 10 - Assistant Prompt Injection & Context Disclosure",
    "secrets": "OWASP A01:2021 - Cryptographic Failures & Hardcoded Credentials",
    "devops": "OWASP A05:2021 - Security Misconfiguration",
    "exposed_files": "OWASP A05:2021 - Sensitive Data Exposure (Exposed Infrastructure Files)",
    "storage": "OWASP A01:2021 - Insecure Storage & Unauthenticated Object Buckets",
    "media": "OWASP API1:2023 - Unauthenticated Media Exposure & Predictable Path IDOR",
    "headers": "OWASP A05:2021 - Missing Defense-in-Depth Security Headers / CORS",
    "cookies": "OWASP A01:2021 - Insecure Session Management & Cookie Flags",
    "pii": "OWASP API3:2023 - Broken Object Property Level Authorization (PII Leakage)",
    "rbac": "OWASP API5:2023 - Broken Function Level Authorization (RBAC Matrix)",
}


def extract_captured_artifacts(findings: List[Finding], audit: Audit) -> List[Dict[str, Any]]:
    """
    Extract sensitive environment values, leaked credentials, hardcoded keys,
    and captured multi-tenant identifiers from findings and evidences.
    """
    artifacts: List[Dict[str, Any]] = []
    seen: set = set()

    # 1. Inspect findings & evidence objects
    for f in findings:
        for ev in f.evidences:
            # Check response_excerpt for structured JSON evidence
            if ev.response_excerpt:
                try:
                    data = json.loads(ev.response_excerpt)
                    if isinstance(data, dict):
                        # Extract bundle secrets
                        for s in data.get("secrets", []):
                            s_val = s.get("secret", "")
                            if s_val and s_val not in seen:
                                seen.add(s_val)
                                artifacts.append({
                                    "type": s.get("type", "Hardcoded Credential"),
                                    "source": ev.request_url,
                                    "name": s.get("pattern_name", "Leaked Key / Token"),
                                    "value": s_val,
                                    "impact": "Hardcoded credential extracted from client JavaScript bundles.",
                                    "severity": "critical" if any(k in s.get("type", "").lower() for k in ("jwt", "key", "secret", "uri")) else "high",
                                })

                        # Extract exposed infrastructure files (.env, .git, etc.)
                        for ef in data.get("exposed_files", []):
                            ef_path = ef.get("path", "")
                            if ef_path and ef_path not in seen:
                                seen.add(ef_path)
                                artifacts.append({
                                    "type": "Exposed Configuration / Environment File",
                                    "source": ef.get("url", ev.request_url),
                                    "name": ef_path,
                                    "value": ef.get("excerpt", "Publicly accessible without authentication"),
                                    "impact": "Sensitive server file (.env or config) publicly accessible over HTTP.",
                                    "severity": "critical" if ".env" in ef_path else "high",
                                })

                        # Extract unlinked internal routes
                        for r in data.get("internal_routes", []):
                            if r not in seen:
                                seen.add(r)
                                artifacts.append({
                                    "type": "Disclosed Internal API Route",
                                    "source": ev.request_url,
                                    "name": "Hidden Endpoint",
                                    "value": r,
                                    "impact": "Unlinked administrative or private API route extracted from script literals.",
                                    "severity": "medium",
                                })

                        # Extract media leaks & predictable documents
                        for ml in data.get("media_leaks", []):
                            m_url = ml.get("url", "")
                            if m_url and m_url not in seen:
                                seen.add(m_url)
                                artifacts.append({
                                    "type": "Exposed User Media / Document",
                                    "source": m_url,
                                    "name": ml.get("vector", "Unauthenticated Media Access"),
                                    "value": f"{ml.get('content_type', 'media')} ({ml.get('content_length', '0')} bytes) - {ml.get('description', '')}",
                                    "impact": "Private user media or document accessible outside application without authentication controls.",
                                    "severity": "critical" if any(ext in m_url.lower() for ext in (".pdf", ".docx", ".xlsx", "invoice", "tax", "contract", "salary")) else "high",
                                })
                except Exception:
                    pass

            # Inspect observations for explicit environment variables or tokens
            obs = ev.actual_observation or ""
            if ".env" in obs or "environment file" in obs.lower():
                key = f"env_{ev.request_url}"
                if key not in seen:
                    seen.add(key)
                    artifacts.append({
                        "type": "Exposed Environment File",
                        "source": ev.request_url,
                        "name": ".env Configuration",
                        "value": obs[:300],
                        "impact": "Exposed environment file leaking backend variables and configurations.",
                        "severity": "critical",
                    })

            if "eyJ" in obs:
                for token_match in re.findall(r'\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+)\b', obs):
                    if token_match not in seen:
                        seen.add(token_match)
                        artifacts.append({
                            "type": "Authentication Secret / JWT Token",
                            "source": ev.request_url,
                            "name": "Hardcoded JWT Token",
                            "value": token_match,
                            "impact": "Active authentication token leaked in response body or script bundle.",
                            "severity": "critical",
                        })

    return artifacts


def calculate_overall_risk(findings: List[Finding]) -> str:
    """Determine highest system risk rating based on confirmed findings."""
    severities = {f.severity.lower() for f in findings}
    if "critical" in severities:
        return "CRITICAL"
    if "high" in severities:
        return "HIGH"
    if "medium" in severities:
        return "MEDIUM"
    if "low" in severities:
        return "LOW"
    return "INFORMATIONAL" if findings else "LOW / NO VULNERABILITIES IDENTIFIED"


def generate_json_report(
    audit: Audit,
    pages: List[DiscoveredPage],
    endpoints: List[DiscoveredEndpoint],
    findings: List[Finding],
) -> Dict[str, Any]:
    """Generate a structured, professional JSON audit report."""
    severity_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.severity.lower()
        severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1

    captured_artifacts = extract_captured_artifacts(findings, audit)

    return {
        "report_metadata": {
            "title": f"Penetration Test Report - {audit.name}",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "classification": "STRICTLY CONFIDENTIAL",
            "platform_version": "0.1.0",
        },
        "target_overview": {
            "audit_id": audit.id,
            "audit_name": audit.name,
            "target_url": audit.target_url,
            "status": audit.status,
            "requests_made": audit.requests_made,
            "max_requests": audit.max_requests,
            "authorized_domains": [s.value for s in audit.scopes],
        },
        "executive_summary": {
            "overall_risk_rating": calculate_overall_risk(findings),
            "total_findings": len(findings),
            "severity_breakdown": severity_breakdown,
            "captured_artifacts_count": len(captured_artifacts),
            "attack_surface_size": {
                "pages": len(pages),
                "endpoints": len(endpoints),
            },
        },
        "captured_artifacts": captured_artifacts,
        "findings": [
            {
                "id": f"SEC-{idx+1:03d}",
                "database_id": f.id,
                "title": f.title,
                "category": f.category,
                "owasp_mapping": OWASP_CATEGORY_MAP.get(f.category, "OWASP Top 10 Security Weakness"),
                "severity": f.severity.upper(),
                "confidence": f.confidence.upper(),
                "status": f.status.upper(),
                "affected_url": f.affected_url,
                "description": f.description,
                "remediation": f.remediation,
                "evidences": [
                    {
                        "test_id": ev.test_id,
                        "request_method": ev.request_method,
                        "request_url": ev.request_url,
                        "hypothesis": ev.hypothesis,
                        "expected_behavior": ev.expected_behavior,
                        "observation": ev.actual_observation,
                        "response_excerpt": ev.response_excerpt,
                        "validation_outcome": ev.validation_outcome,
                    }
                    for ev in f.evidences
                ],
            }
            for idx, f in enumerate(findings)
        ],
        "attack_surface": {
            "pages": [{"url": p.url, "status_code": p.status_code, "forms_count": len(p.forms)} for p in pages],
            "endpoints": [{"method": ep.method, "url": ep.url, "requires_auth": ep.requires_auth} for ep in endpoints],
        },
        "methodology": {
            "standard": "OWASP Web Security Testing Guide (WSTG) / OWASP API Security Top 10",
            "testing_type": "Authorized Autonomous Penetration Test",
            "scope_conformance": "Strict domain boundary matching with private IP / SSRF safeguards enforced pre-request",
            "safety_charter": "Non-destructive testing only; denial-of-service, data wiping, and credential stuffing strictly excluded.",
        },
    }


def generate_markdown_report(
    audit: Audit,
    pages: List[DiscoveredPage],
    endpoints: List[DiscoveredEndpoint],
    findings: List[Finding],
) -> str:
    """Generate a clean, professional Markdown security audit report without emojis."""
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev_counts[f.severity.lower()] = sev_counts.get(f.severity.lower(), 0) + 1

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    overall_risk = calculate_overall_risk(findings)
    captured_artifacts = extract_captured_artifacts(findings, audit)

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sorted_findings = sorted(findings, key=lambda f: severity_order.get(f.severity.lower(), 5))

    md = f"""# Autonomous Penetration Testing Report // VyomX Security Platform
**CONFIDENTIALITY:** STRICTLY CONFIDENTIAL // PREPARED BY VyomX  
**TARGET APPLICATION:** `{audit.target_url}`  
**ASSESSMENT TITLE:** {audit.name}  
**DATE OF GENERATION:** {timestamp}  
**ENGAGEMENT ID:** `{audit.id}`  
**OVERALL RISK RATING:** [{overall_risk}]  
**HTTP REQUESTS EXPENDED:** {audit.requests_made} / {audit.max_requests} budget  

---

## 1. Executive Summary

An authorized, autonomous penetration test was conducted against `{audit.target_url}` using systematic network reconnaissance, client bundle decompilation, and non-deterministic security test execution. Testing evaluated multi-tenant isolation, authentication integrity, input validation, and infrastructure hygiene in conformance with the OWASP Top 10 and OWASP API Security standards.

### Vulnerability Severity Matrix

| Severity Level | Confirmed Count | Risk Implication |
|---|---|---|
| [CRITICAL] | {sev_counts['critical']} | Immediate compromise of multi-tenant isolation, authentication, or infrastructure control |
| [HIGH] | {sev_counts['high']} | Significant exposure of sensitive user records, access control bypass, or data leakage |
| [MEDIUM] | {sev_counts['medium']} | Security misconfiguration, improper session handling, or excessive data disclosure |
| [LOW] | {sev_counts['low']} | Missing defense-in-depth security headers or informational disclosures |
| [INFORMATIONAL] | {sev_counts['info']} | Environmental metadata or architectural observations |
| **TOTAL CONFIRMED** | **{len(findings)}** | **Total validated vulnerabilities identified within scope** |

---

## 2. Captured Secrets, Environment Variables & Sensitive Artifacts

The assessment captured active credentials, environment variables, and entity identifiers during testing:

"""
    if not captured_artifacts:
        md += "_No active credentials or environment variables were exposed in the evaluated attack surface._\n\n"
    else:
        md += "| Artifact Type | Identifier / Name | Source Asset | Security Impact |\n"
        md += "|---|---|---|---|\n"
        for art in captured_artifacts:
            val_clean = str(art['value']).replace("\n", " ")[:60]
            md += f"| [{art['severity'].upper()}] {art['type']} | `{art['name']}` | `{art['source']}` | {art['impact']} |\n"
        md += "\n"

    md += """---

## 3. Detailed Vulnerability Findings

"""
    if not sorted_findings:
        md += "_No confirmed security vulnerabilities were identified within the authorized testing scope._\n\n"
    else:
        for idx, f in enumerate(sorted_findings, 1):
            category_owasp = OWASP_CATEGORY_MAP.get(f.category, "OWASP Top 10 Security Weakness")
            md += f"""### SEC-{idx:03d}: [{f.severity.upper()}] {f.title}

- **Vulnerability Reference:** `SEC-{idx:03d}`
- **Severity Rating:** `[{f.severity.upper()}]`
- **Assessment Confidence:** `[{f.confidence.upper()}]`
- **OWASP Classification:** `{category_owasp}`
- **Affected Target Asset:** `{f.affected_url}`

#### Description & Technical Assessment
{f.description}

#### Proof of Concept & Evidence
"""
            for ev in f.evidences:
                md += f"- **Test Module:** `{ev.test_id}`\n"
                md += f"- **Target URL:** `{ev.request_url}`\n"
                md += f"- **Observation:** {ev.actual_observation}\n"
                if ev.response_excerpt:
                    md += f"```text\n{ev.response_excerpt[:400]}\n```\n"

            if f.remediation:
                md += f"""
#### Actionable Remediation Guidance
{f.remediation}
"""
            md += "\n---\n\n"

    md += f"""## 4. Attack Surface & Reconnaissance Inventory

- **Mapped Web Routes & Application Pages:** {len(pages)}
- **Discovered API Endpoints:** {len(endpoints)}
- **Discovered Interactive Forms:** {sum(len(p.forms) for p in pages)}

### Discovered API Endpoints Sample

| HTTP Method | Endpoint URL | Authentication Enforced |
|---|---|---|
"""
    for ep in endpoints[:20]:
        auth_status = "Enforced" if ep.requires_auth else "Unauthenticated / Public"
        md += f"| `{ep.method}` | `{ep.url}` | {auth_status} |\n"

    if len(endpoints) > 20:
        md += f"| ... | _({len(endpoints) - 20} additional endpoints cataloged in JSON export)_ | ... |\n"

    md += """
---

## 5. Methodology & Non-Destructive Charter

- **Testing Standard:** Conformance with OWASP Web Security Testing Guide (WSTG v4.2) and OWASP API Security Top 10.
- **Scope Restrictions:** All outbound probes were strictly constrained to authorized hostnames. Private IPv4/IPv6 ranges and internal cloud metadata services (169.254.169.254) were guarded pre-flight to prevent inadvertent SSRF.
- **Safety Policy:** Strictly non-destructive testing. Denial-of-service, data wiping, and credential stuffing were strictly excluded from the execution engine.
- **Notice:** This document contains proprietary security analysis intended exclusively for authorized system administrators and security personnel.
"""
    return md


def generate_html_report(
    audit: Audit,
    pages: List[DiscoveredPage],
    endpoints: List[DiscoveredEndpoint],
    findings: List[Finding],
) -> str:
    """
    Generate an executive, minimalist, high-contrast HTML security assessment report.
    White background document sheet hosted on an executive dark viewer desk with a clean,
    separate top utility navigation toolbar. Zero emojis.
    """
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev_counts[f.severity.lower()] = sev_counts.get(f.severity.lower(), 0) + 1

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    overall_risk = calculate_overall_risk(findings)
    captured_artifacts = extract_captured_artifacts(findings, audit)

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sorted_findings = sorted(findings, key=lambda f: severity_order.get(f.severity.lower(), 5))

    sev_badge_classes = {
        "critical": "badge-critical",
        "high": "badge-high",
        "medium": "badge-medium",
        "low": "badge-low",
        "info": "badge-info",
    }

    # Generate Findings HTML
    findings_html_list = []
    if not sorted_findings:
        findings_html = """
        <div class="empty-state">
            <p>No confirmed security vulnerabilities were identified within the authorized testing scope.</p>
        </div>
        """
    else:
        for idx, f in enumerate(sorted_findings, 1):
            sev_lower = f.severity.lower()
            badge_cls = sev_badge_classes.get(sev_lower, "badge-info")
            owasp_desc = OWASP_CATEGORY_MAP.get(f.category, "OWASP Top 10 Security Weakness")

            ev_items = []
            for ev in f.evidences:
                raw_box = ""
                if ev.response_excerpt:
                    clean_excerpt = html.escape(ev.response_excerpt[:500])
                    raw_box = f"""
                    <div class="code-header">EVIDENCE PAYLOAD / EXCERPT</div>
                    <pre class="code-box"><code>{clean_excerpt}</code></pre>
                    """

                ev_items.append(f"""
                <div class="evidence-entry">
                    <div class="evidence-meta">
                        <span class="meta-label">Test ID:</span> <code>{html.escape(ev.test_id)}</code>
                        <span class="meta-separator">//</span>
                        <span class="meta-label">Target:</span> <code>{html.escape(ev.request_url)}</code>
                    </div>
                    <div class="evidence-obs">{html.escape(ev.actual_observation)}</div>
                    {raw_box}
                </div>
                """)

            evidences_html = "".join(ev_items)

            remediation_html = ""
            if f.remediation:
                remediation_html = f"""
                <div class="finding-section">
                    <div class="section-subtitle">Remediation Guidance</div>
                    <div class="remediation-box">{html.escape(f.remediation)}</div>
                </div>
                """

            findings_html_list.append(f"""
            <div class="finding-card" id="finding-{idx}">
                <div class="finding-header">
                    <div class="finding-title-row">
                        <span class="finding-id">SEC-{idx:03d}</span>
                        <h3 class="finding-title">{html.escape(f.title)}</h3>
                        <span class="badge {badge_cls}">[{f.severity.upper()}]</span>
                    </div>
                    <div class="finding-metadata">
                        <span class="meta-label">OWASP:</span> <span class="meta-value">{html.escape(owasp_desc)}</span>
                        <span class="meta-separator">//</span>
                        <span class="meta-label">Category:</span> <span class="meta-value">{html.escape(f.category)}</span>
                        <span class="meta-separator">//</span>
                        <span class="meta-label">Confidence:</span> <span class="meta-value">{html.escape(f.confidence.upper())}</span>
                    </div>
                    <div class="finding-target">
                        <span class="meta-label">Target Asset:</span>
                        <code class="target-url">{html.escape(f.affected_url)}</code>
                    </div>
                </div>

                <div class="finding-body">
                    <div class="finding-section">
                        <div class="section-subtitle">Vulnerability Overview</div>
                        <p class="description-text">{html.escape(f.description)}</p>
                    </div>

                    <div class="finding-section">
                        <div class="section-subtitle">Technical Evidence & Proof of Concept</div>
                        {evidences_html}
                    </div>

                    {remediation_html}
                </div>
            </div>
            """)

        findings_html = "".join(findings_html_list)

    # Generate Artifacts HTML
    artifacts_html_list = []
    if not captured_artifacts:
        artifacts_html = """
        <div class="empty-state">
            <p>No sensitive environment files, credentials, or internal secrets were discovered in the evaluated scope.</p>
        </div>
        """
    else:
        for art in captured_artifacts:
            sev_badge = f'<span class="badge {sev_badge_classes.get(art["severity"].lower(), "badge-info")}">[{art["severity"].upper()}]</span>'
            val_clean = html.escape(str(art["value"])[:120])
            artifacts_html_list.append(f"""
            <tr>
                <td>{sev_badge}</td>
                <td><strong>{html.escape(art['type'])}</strong></td>
                <td><code>{html.escape(art['name'])}</code></td>
                <td><code>{val_clean}</code></td>
                <td>{html.escape(art['impact'])}</td>
            </tr>
            """)
        artifacts_html = f"""
        <table class="data-table">
            <thead>
                <tr>
                    <th style="width: 120px;">Severity</th>
                    <th style="width: 200px;">Artifact Type</th>
                    <th style="width: 180px;">Identifier</th>
                    <th>Extracted Excerpt / Value</th>
                    <th>Security Risk</th>
                </tr>
            </thead>
            <tbody>
                {''.join(artifacts_html_list)}
            </tbody>
        </table>
        """

    # Generate Endpoints Sample HTML
    endpoints_rows = []
    for ep in endpoints[:25]:
        auth_str = "Enforced" if ep.requires_auth else "Public / Unauthenticated"
        endpoints_rows.append(f"""
        <tr>
            <td><code>{html.escape(ep.method)}</code></td>
            <td><code>{html.escape(ep.url)}</code></td>
            <td>{auth_str}</td>
        </tr>
        """)
    endpoints_table_html = "".join(endpoints_rows)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VyomX // Security Assessment Report // {html.escape(audit.name)}</title>
    <style>
        /* Modern Minimalist Report Styling (No Emojis) */
        *, *::before, *::after {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }}

        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            background-color: #0c0f17;
            color: #0f172a;
            line-height: 1.6;
            font-size: 14px;
            -webkit-font-smoothing: antialiased;
        }}

        /* SEPARATE VIEWER TOOLBAR (Completely detached from report document) */
        .viewer-toolbar {{
            position: sticky;
            top: 0;
            z-index: 1000;
            width: 100%;
            background-color: #09090b;
            border-bottom: 1px solid #27272a;
            padding: 10px 24px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            box-shadow: 0 4px 14px rgba(0, 0, 0, 0.4);
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        }}

        .toolbar-brand {{
            display: flex;
            align-items: center;
            gap: 10px;
        }}

        .toolbar-brand-name {{
            font-size: 14.5px;
            font-weight: 800;
            letter-spacing: -0.01em;
            color: #ffffff;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            margin-right: 2px;
        }}

        .report-brand-row {{
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: 18px;
        }}

        .report-brand-name {{
            font-size: 19px;
            font-weight: 800;
            letter-spacing: -0.02em;
            color: #0f172a;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        }}

        .report-brand-tag {{
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.08em;
            color: #64748b;
            text-transform: uppercase;
            background: #f1f5f9;
            border: 1px solid #cbd5e1;
            padding: 2px 7px;
            border-radius: 2px;
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        }}

        .toolbar-pill {{
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.08em;
            color: #a1a1aa;
            background-color: #18181b;
            border: 1px solid #3f3f46;
            padding: 3px 8px;
            border-radius: 3px;
            text-transform: uppercase;
        }}

        .toolbar-title {{
            font-size: 12px;
            color: #e4e4e7;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            max-width: 480px;
        }}

        .toolbar-title code {{
            color: #d4d4d8;
            background-color: #18181b;
            border: 1px solid #27272a;
            padding: 2px 6px;
            border-radius: 2px;
            font-size: 11px;
        }}

        .toolbar-actions {{
            display: flex;
            gap: 8px;
        }}

        .btn {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            font-size: 11.5px;
            font-weight: 600;
            padding: 6px 13px;
            border-radius: 3px;
            cursor: pointer;
            text-decoration: none;
            display: inline-flex;
            align-items: center;
            border: 1px solid #3f3f46;
            background-color: #18181b;
            color: #e4e4e7;
            transition: all 0.15s ease;
        }}

        .btn:hover {{
            background-color: #27272a;
            border-color: #71717a;
            color: #ffffff;
        }}

        .btn-primary {{
            background-color: #ffffff;
            color: #09090b;
            border-color: #ffffff;
            font-weight: 700;
        }}

        .btn-primary:hover {{
            background-color: #e4e4e7;
            border-color: #e4e4e7;
            color: #000000;
        }}

        /* DOCUMENT WORKSPACE CANVAS */
        .document-canvas {{
            padding: 36px 16px 80px 16px;
            min-height: calc(100vh - 50px);
        }}

        /* PURE WHITE REPORT SHEET (Looks like an authentic paper deliverable) */
        .document-sheet {{
            max-width: 960px;
            margin: 0 auto;
            background-color: #ffffff;
            color: #0f172a;
            padding: 56px 64px;
            border-radius: 4px;
            box-shadow: 0 12px 36px rgba(0, 0, 0, 0.45);
            border: 1px solid #cbd5e1;
        }}

        /* Header Section inside Document */
        .report-header {{
            border-bottom: 2px solid #0f172a;
            padding-bottom: 24px;
            margin-bottom: 36px;
        }}

        .report-header .title-pre {{
            font-size: 11.5px;
            font-weight: 700;
            letter-spacing: 0.1em;
            color: #64748b;
            text-transform: uppercase;
            margin-bottom: 6px;
        }}

        .report-header h1 {{
            font-size: 26px;
            font-weight: 800;
            letter-spacing: -0.02em;
            color: #0f172a;
            line-height: 1.25;
            margin-bottom: 20px;
        }}

        .header-meta-grid {{
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 16px;
            padding: 16px;
            background-color: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 4px;
        }}

        .meta-item .meta-label {{
            font-size: 10.5px;
            text-transform: uppercase;
            font-weight: 700;
            letter-spacing: 0.05em;
            color: #64748b;
            display: block;
            margin-bottom: 4px;
        }}

        .meta-item .meta-value {{
            font-size: 13px;
            font-weight: 600;
            color: #0f172a;
            word-break: break-all;
        }}

        /* Section Headings */
        .section {{
            margin-bottom: 44px;
        }}

        .section-header {{
            display: flex;
            justify-content: space-between;
            align-items: baseline;
            border-bottom: 1px solid #cbd5e1;
            padding-bottom: 8px;
            margin-bottom: 20px;
        }}

        .section-header h2 {{
            font-size: 17px;
            font-weight: 700;
            letter-spacing: -0.01em;
            color: #0f172a;
            text-transform: uppercase;
        }}

        .section-header .section-count {{
            font-size: 11.5px;
            font-weight: 600;
            color: #64748b;
        }}

        /* Severity Badges (No Emojis) */
        .badge {{
            display: inline-block;
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.06em;
            text-transform: uppercase;
            padding: 2px 7px;
            border-radius: 2px;
            border: 1px solid transparent;
            vertical-align: middle;
        }}

        .badge-critical {{
            background-color: #fef2f2;
            color: #991b1b;
            border-color: #fecaca;
        }}

        .badge-high {{
            background-color: #fff7ed;
            color: #9a3412;
            border-color: #fed7aa;
        }}

        .badge-medium {{
            background-color: #fefce8;
            color: #854d0e;
            border-color: #fef08a;
        }}

        .badge-low {{
            background-color: #f1f5f9;
            color: #334155;
            border-color: #cbd5e1;
        }}

        .badge-info {{
            background-color: #f8fafc;
            color: #334155;
            border-color: #e2e8f0;
        }}

        /* Matrix Table */
        .data-table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
            margin-bottom: 20px;
        }}

        .data-table th, .data-table td {{
            padding: 10px 14px;
            text-align: left;
            border-bottom: 1px solid #e2e8f0;
        }}

        .data-table th {{
            background-color: #f8fafc;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.05em;
            text-transform: uppercase;
            color: #475569;
            border-top: 1px solid #e2e8f0;
        }}

        .data-table tr:hover td {{
            background-color: #fafafa;
        }}

        /* Finding Cards */
        .finding-card {{
            border: 1px solid #cbd5e1;
            border-radius: 4px;
            margin-bottom: 24px;
            background-color: #ffffff;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.04);
            page-break-inside: avoid;
        }}

        .finding-header {{
            padding: 16px 20px;
            background-color: #f8fafc;
            border-bottom: 1px solid #e2e8f0;
        }}

        .finding-title-row {{
            display: flex;
            align-items: center;
            gap: 12px;
            margin-bottom: 8px;
        }}

        .finding-id {{
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 11.5px;
            font-weight: 700;
            color: #475569;
            background: #e2e8f0;
            padding: 2px 6px;
            border-radius: 2px;
        }}

        .finding-title {{
            font-size: 15.5px;
            font-weight: 700;
            color: #0f172a;
            flex-grow: 1;
        }}

        .finding-metadata {{
            font-size: 12px;
            color: #64748b;
            margin-bottom: 6px;
        }}

        .meta-separator {{
            margin: 0 6px;
            color: #cbd5e1;
        }}

        .finding-target {{
            font-size: 12px;
        }}

        .target-url {{
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 12px;
            background-color: #ffffff;
            border: 1px solid #e2e8f0;
            padding: 2px 6px;
            border-radius: 2px;
            color: #0f172a;
        }}

        .finding-body {{
            padding: 20px;
        }}

        .finding-section {{
            margin-bottom: 16px;
        }}

        .finding-section:last-child {{
            margin-bottom: 0;
        }}

        .section-subtitle {{
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #475569;
            margin-bottom: 6px;
        }}

        .description-text {{
            font-size: 13.5px;
            color: #1e293b;
            line-height: 1.6;
        }}

        /* Evidence & Code Box */
        .evidence-entry {{
            background-color: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 3px;
            padding: 12px 14px;
            margin-bottom: 10px;
        }}

        .evidence-meta {{
            font-size: 11px;
            color: #64748b;
            margin-bottom: 6px;
        }}

        .evidence-obs {{
            font-size: 13px;
            color: #0f172a;
            margin-bottom: 8px;
        }}

        .code-header {{
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.05em;
            color: #64748b;
            text-transform: uppercase;
            margin-top: 8px;
            margin-bottom: 4px;
        }}

        .code-box {{
            background-color: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 3px;
            padding: 10px 12px;
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 12px;
            color: #0f172a;
            overflow-x: auto;
            white-space: pre-wrap;
            word-break: break-all;
        }}

        .remediation-box {{
            background-color: #f8fafc;
            border-left: 3px solid #0f172a;
            padding: 12px 16px;
            font-size: 13px;
            color: #1e293b;
        }}

        .empty-state {{
            padding: 24px;
            background-color: #f8fafc;
            border: 1px dashed #cbd5e1;
            border-radius: 4px;
            text-align: center;
            color: #64748b;
            font-size: 13px;
        }}

        /* Footer */
        .report-footer {{
            border-top: 1px solid #e2e8f0;
            padding-top: 24px;
            margin-top: 48px;
            font-size: 11px;
            color: #94a3b8;
            display: flex;
            justify-content: space-between;
        }}

        /* Document Layout for Print & Screen */
        .print-doc-layout {{
            width: 100%;
            border-collapse: collapse;
            border: none;
            background: transparent;
        }}

        .print-doc-layout > tbody > tr > td {{
            padding: 0;
            border: none;
        }}

        .print-page-header, .print-page-footer {{
            display: none;
        }}

        /* Print Specifics (Hides viewer toolbar, eliminates browser URL/date/page headers, enforces clean margins) */
        @media print {{
            @page {{
                size: A4 portrait;
                margin: 0; /* Suppresses browser default URL, date, and 1/7 page numbers */
            }}

            html, body {{
                margin: 0 !important;
                padding: 0 !important;
                background-color: #ffffff !important;
                color: #0f172a !important;
                font-size: 11px !important;
                line-height: 1.45 !important;
                -webkit-print-color-adjust: exact !important;
                print-color-adjust: exact !important;
            }}

            .viewer-toolbar {{
                display: none !important;
            }}

            .document-canvas {{
                padding: 0 !important;
                margin: 0 !important;
                background-color: #ffffff !important;
                min-height: auto !important;
            }}

            .document-sheet {{
                box-shadow: none !important;
                border: none !important;
                border-radius: 0 !important;
                max-width: 100% !important;
                width: 100% !important;
                margin: 0 !important;
                padding: 0 16mm !important; /* Left & Right paper margins */
            }}

            .print-page-header {{
                display: table-header-group !important;
            }}

            .print-page-footer {{
                display: table-footer-group !important;
            }}

            .print-running-header {{
                display: flex !important;
                justify-content: space-between !important;
                align-items: center !important;
                font-size: 8px !important;
                font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace !important;
                color: #94a3b8 !important;
                border-bottom: 1px solid #e2e8f0 !important;
                padding-top: 10mm !important;
                padding-bottom: 3mm !important;
                margin-bottom: 5mm !important;
                text-transform: uppercase !important;
                letter-spacing: 0.05em !important;
            }}

            .print-running-footer {{
                display: flex !important;
                justify-content: space-between !important;
                align-items: center !important;
                font-size: 8px !important;
                font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace !important;
                color: #94a3b8 !important;
                border-top: 1px solid #e2e8f0 !important;
                padding-top: 3mm !important;
                padding-bottom: 10mm !important;
                margin-top: 5mm !important;
                text-transform: uppercase !important;
                letter-spacing: 0.05em !important;
            }}

            .finding-card {{
                box-shadow: none !important;
                border-color: #cbd5e1 !important;
                break-inside: avoid !important;
                page-break-inside: avoid !important;
                margin-bottom: 16px !important;
            }}

            .report-header {{
                break-inside: avoid !important;
                page-break-inside: avoid !important;
                margin-bottom: 24px !important;
                padding-bottom: 18px !important;
            }}

            .header-meta-grid {{
                break-inside: avoid !important;
                page-break-inside: avoid !important;
            }}

            .section {{
                break-inside: auto !important;
                page-break-inside: auto !important;
                margin-bottom: 28px !important;
            }}

            .section-header {{
                break-after: avoid !important;
                page-break-after: avoid !important;
                break-inside: avoid !important;
                page-break-inside: avoid !important;
                margin-bottom: 14px !important;
            }}

            h1, h2, h3, h4 {{
                break-after: avoid !important;
                page-break-after: avoid !important;
            }}

            .data-table {{
                margin-bottom: 16px !important;
            }}

            .data-table tr {{
                break-inside: avoid !important;
                page-break-inside: avoid !important;
            }}

            .data-table th, .data-table td {{
                padding: 7px 10px !important;
                font-size: 10.5px !important;
            }}

            .evidence-entry {{
                break-inside: avoid !important;
                page-break-inside: avoid !important;
                padding: 10px 12px !important;
                margin-bottom: 8px !important;
            }}

            .code-box {{
                break-inside: avoid !important;
                page-break-inside: avoid !important;
                white-space: pre-wrap !important;
                word-break: break-all !important;
                overflow-wrap: break-word !important;
                font-size: 10px !important;
                padding: 8px 10px !important;
            }}

            .remediation-box {{
                break-inside: avoid !important;
                page-break-inside: avoid !important;
                font-size: 11px !important;
                padding: 8px 12px !important;
            }}

            .report-footer {{
                break-inside: avoid !important;
                page-break-inside: avoid !important;
            }}
        }}
    </style>
</head>
<body>
    <!-- External Viewer Navigation Toolbar -->
    <header class="viewer-toolbar">
        <div class="toolbar-brand">
            <svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" style="width: 22px; height: 22px; flex-shrink: 0;">
                <rect width="32" height="32" rx="6" fill="#18181b" stroke="#3f3f46" stroke-width="1"/>
                <path d="M7 23.5L16 11.5L25 23.5H21.5L16 16.2L10.5 23.5H7Z" fill="#71717a"/>
                <path d="M7 8.5L16 20.5L25 8.5H21.5L16 15.8L10.5 8.5H7Z" fill="#ffffff"/>
                <polygon points="16,13.8 18.2,16 16,18.2 13.8,16" fill="#ffffff"/>
            </svg>
            <span class="toolbar-brand-name">VyomX</span>
            <span class="toolbar-pill">AUDIT VIEWER</span>
            <span class="toolbar-title">{html.escape(audit.name)} &bull; <code>{html.escape(audit.target_url)}</code></span>
        </div>
        <div class="toolbar-actions">
            <button class="btn btn-primary" onclick="window.print()">Print / Save PDF</button>
            <button class="btn" id="btn-fullscreen" onclick="toggleReportFullscreen()" title="Toggle full screen viewing mode without browser address bar or tabs">Fullscreen</button>
            <a class="btn" href="?format=html&download=true">Download HTML</a>
            <a class="btn" href="?format=markdown">Download Markdown</a>
            <a class="btn" href="?format=json">Download JSON</a>
        </div>
    </header>

    <!-- Document Workspace Canvas -->
    <div class="document-canvas">
        <div class="document-sheet">
            <table class="print-doc-layout">
                <thead class="print-page-header">
                    <tr>
                        <td>
                            <div class="print-running-header">
                                <span class="running-left">VyomX // CONFIDENTIAL SECURITY ASSESSMENT</span>
                                <span class="running-right">{html.escape(audit.target_url)}</span>
                            </div>
                        </td>
                    </tr>
                </thead>
                <tfoot class="print-page-footer">
                    <tr>
                        <td>
                            <div class="print-running-footer">
                                <span class="running-left">CONFIDENTIAL // STRICTLY FOR AUTHORIZED RECIPIENTS</span>
                                <span class="running-right">VyomX PLATFORM v1.0</span>
                            </div>
                        </td>
                    </tr>
                </tfoot>
                <tbody>
                    <tr>
                        <td>
                            <!-- Header inside the Report -->
                            <header class="report-header">
                <div class="report-brand-row">
                    <!-- VyomX Official Logo (White/Light Background Variant for Document Deliverables & Print/PDF) -->
                    <svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" style="width: 26px; height: 26px; flex-shrink: 0;">
                        <rect x="0.5" y="0.5" width="31" height="31" rx="6.5" fill="#f4f4f5" stroke="#e4e4e7" stroke-width="1"/>
                        <path d="M7 23.5L16 11.5L25 23.5H21.5L16 16.2L10.5 23.5H7Z" fill="#52525b"/>
                        <path d="M7 8.5L16 20.5L25 8.5H21.5L16 15.8L10.5 8.5H7Z" fill="#09090b"/>
                        <polygon points="16,13.8 18.2,16 16,18.2 13.8,16" fill="#09090b"/>
                    </svg>
                    <span class="report-brand-name">VyomX</span>
                    <span class="report-brand-tag">SECURITY ASSESSMENT DELIVERABLE</span>
                </div>
                <div class="title-pre">OFFENSIVE SECURITY ENGAGEMENT REPORT</div>
                <h1>Autonomous Penetration Testing Assessment</h1>
                <div class="header-meta-grid">
                    <div class="meta-item">
                        <span class="meta-label">Target Application</span>
                        <span class="meta-value">{html.escape(audit.target_url)}</span>
                    </div>
                    <div class="meta-item">
                        <span class="meta-label">Engagement Name</span>
                        <span class="meta-value">{html.escape(audit.name)}</span>
                    </div>
                    <div class="meta-item">
                        <span class="meta-label">Assessment Date</span>
                        <span class="meta-value">{timestamp}</span>
                    </div>
                    <div class="meta-item">
                        <span class="meta-label">Overall Risk Posture</span>
                        <span class="meta-value"><span class="badge {sev_badge_classes.get(overall_risk.lower(), 'badge-info')}">[{overall_risk}]</span></span>
                    </div>
                </div>
            </header>

            <!-- Section 1: Executive Summary -->
            <section class="section">
                <div class="section-header">
                    <h2>1. Executive Summary</h2>
                </div>
                <p style="margin-bottom: 16px; font-size: 13.5px; color: #334155;">
                    An authorized, autonomous penetration test was conducted against <code>{html.escape(audit.target_url)}</code> using deterministic browser network discovery, client JavaScript chunk decompilation, and iterative non-deterministic security test execution. Testing evaluated multi-tenant boundary isolation, authentication integrity, input validation, and infrastructure hygiene in strict alignment with OWASP API Security and OWASP Top 10 standards.
                </p>

                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Severity Level</th>
                            <th style="width: 140px;">Confirmed Count</th>
                            <th>Risk Implication</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td><span class="badge badge-critical">[CRITICAL]</span></td>
                            <td><strong>{sev_counts['critical']}</strong></td>
                            <td>Direct compromise of multi-tenant isolation, unauthenticated administrative access, or credential exposure</td>
                        </tr>
                        <tr>
                            <td><span class="badge badge-high">[HIGH]</span></td>
                            <td><strong>{sev_counts['high']}</strong></td>
                            <td>Cross-tenant data exposure, authentication verb tampering, or CORS arbitrary origin reflection with credentials</td>
                        </tr>
                        <tr>
                            <td><span class="badge badge-medium">[MEDIUM]</span></td>
                            <td><strong>{sev_counts['medium']}</strong></td>
                            <td>DevOps infrastructure misconfigurations, server version disclosures, or improper cookie flags</td>
                        </tr>
                        <tr>
                            <td><span class="badge badge-low">[LOW]</span></td>
                            <td><strong>{sev_counts['low']}</strong></td>
                            <td>Missing defense-in-depth HTTP security headers (CSP, HSTS, X-Frame-Options)</td>
                        </tr>
                        <tr>
                            <td><span class="badge badge-info">[INFORMATIONAL]</span></td>
                            <td><strong>{sev_counts['info']}</strong></td>
                            <td>Architectural observations and environmental fingerprinting</td>
                        </tr>
                        <tr style="background-color: #f8fafc; font-weight: bold;">
                            <td>TOTAL CONFIRMED</td>
                            <td>{len(findings)}</td>
                            <td>Total validated security findings within approved scope</td>
                        </tr>
                    </tbody>
                </table>
            </section>

            <!-- Section 2: Captured Secrets & Environment Variables -->
            <section class="section">
                <div class="section-header">
                    <h2>2. Captured Secrets, Environment Variables & Sensitive Artifacts</h2>
                    <span class="section-count">{len(captured_artifacts)} ARTIFACTS RECORDED</span>
                </div>
                <p style="margin-bottom: 16px; font-size: 13.5px; color: #334155;">
                    During the assessment, client bundle analysis, endpoint probing, and parameter harvesting yielded sensitive credentials, environment files, and multi-tenant identifiers:
                </p>
                {artifacts_html}
            </section>

            <!-- Section 3: Technical Findings -->
            <section class="section">
                <div class="section-header">
                    <h2>3. Detailed Technical Vulnerability Findings</h2>
                    <span class="section-count">{len(findings)} VULNERABILITIES IDENTIFIED</span>
                </div>
                {findings_html}
            </section>

            <!-- Section 4: Attack Surface Inventory -->
            <section class="section">
                <div class="section-header">
                    <h2>4. Attack Surface & Reconnaissance Inventory</h2>
                </div>
                <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 24px;">
                    <div style="padding: 16px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 4px;">
                        <div style="font-size: 11px; text-transform: uppercase; font-weight: 700; color: #64748b;">Mapped Web Pages</div>
                        <div style="font-size: 24px; font-weight: 800; color: #0f172a;">{len(pages)}</div>
                    </div>
                    <div style="padding: 16px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 4px;">
                        <div style="font-size: 11px; text-transform: uppercase; font-weight: 700; color: #64748b;">Discovered API Endpoints</div>
                        <div style="font-size: 24px; font-weight: 800; color: #0f172a;">{len(endpoints)}</div>
                    </div>
                    <div style="padding: 16px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 4px;">
                        <div style="font-size: 11px; text-transform: uppercase; font-weight: 700; color: #64748b;">Interactive Forms</div>
                        <div style="font-size: 24px; font-weight: 800; color: #0f172a;">{sum(len(p.forms) for p in pages)}</div>
                    </div>
                </div>

                <div class="section-subtitle">Cataloged API Endpoints (Sample)</div>
                <table class="data-table">
                    <thead>
                        <tr>
                            <th style="width: 100px;">Method</th>
                            <th>Endpoint URL</th>
                            <th style="width: 180px;">Authentication</th>
                        </tr>
                    </thead>
                    <tbody>
                        {endpoints_table_html}
                    </tbody>
                </table>
            </section>

            <!-- Section 5: Methodology -->
            <section class="section">
                <div class="section-header">
                    <h2>5. Methodology & Non-Destructive Testing Charter</h2>
                </div>
                <p style="font-size: 13.5px; color: #334155; line-height: 1.6; margin-bottom: 12px;">
                    <strong>Testing Standards:</strong> Assessment activities adhered to the OWASP Web Security Testing Guide (WSTG v4.2) and the OWASP API Security Top 10 guidelines.
                </p>
                <p style="font-size: 13.5px; color: #334155; line-height: 1.6; margin-bottom: 12px;">
                    <strong>Scope Restrictions & SSRF Guard:</strong> All outbound HTTP requests were validated through an automated policy gate restricting destinations strictly to authorized targets (<code>{html.escape(audit.target_url)}</code>). RFC 1918 private IPv4 addresses, loopback hosts, link-local addresses, and cloud instance metadata services (<code>169.254.169.254</code>) were blocked pre-flight.
                </p>
                <p style="font-size: 13.5px; color: #334155; line-height: 1.6;">
                    <strong>Safety Policy:</strong> The assessment employed non-destructive methods. Denial-of-service tests, resource starvation, data wiping, and indiscriminate brute-forcing were strictly prohibited.
                </p>
            </section>

            <!-- Footer inside the Report Sheet -->
            <footer class="report-footer">
                <div>CONFIDENTIAL // PREPARED BY VyomX AUTONOMOUS SECURITY ENGINE</div>
                <div>VyomX SECURITY PLATFORM v1.0 // {timestamp}</div>
            </footer>
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>
    </div>
    <script>
        function toggleReportFullscreen() {{
            if (!document.fullscreenElement && !document.webkitFullscreenElement) {{
                var el = document.documentElement;
                if (el.requestFullscreen) {{
                    el.requestFullscreen();
                }} else if (el.webkitRequestFullscreen) {{
                    el.webkitRequestFullscreen();
                }}
            }} else {{
                if (document.exitFullscreen) {{
                    document.exitFullscreen();
                }} else if (document.webkitExitFullscreen) {{
                    document.webkitExitFullscreen();
                }}
            }}
        }}
        function updateFullscreenBtn() {{
            var btn = document.getElementById('btn-fullscreen');
            if (btn) {{
                var isFs = Boolean(document.fullscreenElement || document.webkitFullscreenElement);
                btn.textContent = isFs ? 'Exit Fullscreen' : 'Fullscreen';
            }}
        }}
        document.addEventListener('fullscreenchange', updateFullscreenBtn);
        document.addEventListener('webkitfullscreenchange', updateFullscreenBtn);
    </script>
</body>
</html>
"""
