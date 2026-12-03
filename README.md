# VyomX — Autonomous Penetration Testing Engine

VyomX is an asynchronous, agent-driven web and API security testing platform. It pairs a headless Playwright SPA crawler with a stateful LangGraph reasoning pipeline and a multi-wave adaptive test executor to map attack surfaces, formulate vulnerability hypotheses, and verify findings with deterministic proof-of-concept probes.

## System Architecture

```mermaid
flowchart LR
    Client["Client / Console"] --> API["FastAPI API Tier"]
    API -->|Enqueue Jobs| Queue["ARQ Worker Queue (Redis)"]
    API <-->|Live Logs| PubSub["Redis Pub/Sub"]
    Queue --> Crawler["Playwright Crawler"]
    Queue --> Executor["Multi-Wave Test Executor"]
    Crawler --> DB["PostgreSQL 16 / SQLite (Alembic)"]
    Executor --> DB
    Executor -->|Token-Bucket Rate Limit| Target["Target Application"]
    Executor -->|Stream Events| PubSub
    PubSub -->|WebSocket| Client
```

## Agent & Reasoning Architecture

The autonomous testing loop separates **AI-driven hypothesis formulation** from **deterministic policy enforcement** and **adaptive multi-wave execution**:

```mermaid
flowchart LR
    Surface["Discovered Surface (Pages, APIs, Entity IDs)"] --> Hyp["ai_hypothesis_generation (LLM Reasoning Engine)"]
    Hyp --> Plan["test_planning (Candidate TestPlans)"]
    Plan --> Gate{"policy_scope_validation (Scope, SSRF & Budget Gate)"}
    Gate -->|rejected| Stop["Halt / Reject"]
    Gate -->|approved| Wave["Multi-Wave Executor (Up to 5 Waves)"]
    Wave -->|Confirmed Findings & Leaked Tokens| Adapt["Adaptive Follow-Up & Credential Correlation"]
    Adapt -->|Next Wave| Wave
```

1. **Stateful Planning (`agents/workflow.py`, `agents/planner.py`)**: A LangGraph `StateGraph` (`AuditState` persisted via `AsyncSqliteSaver` checkpoints) feeds discovered pages, endpoints, and forms into `ai_hypothesis_generation`, which uses the configured LLM provider to generate structured `SecurityHypothesis` objects mapped to concrete `TestPlan`s in `test_planning`.
2. **Deterministic Policy Gate (`agents/policy_gate.py`)**: Every candidate `TestPlan` is validated against authorized domains, SSRF/private-IP rules (`ip_guard.py`), safety classifications, and remaining request budgets before execution.
3. **Multi-Wave Adaptive Loop (`core/execution/`)**: `wave_manager.py` scores and prioritizes unprobed vectors using discovered entity IDs and prior findings. As waves execute, `intelligence.py` elevates leaked JWTs/internal routes from client bundles for downstream tests, while `adaptive_agent.py` synthesizes deeper follow-up hypotheses (e.g., pivoting from `api.auth_bypass` or `api.idor_bola` into `api.nosql_injection`, `api.rbac_matrix`, or `api.pii_leakage`) until the surface is exhausted.

## Architectural Highlights

- **Cohesive Domain Packages**:
  - `core/crawler/` isolates browser lifecycle (`engine.py`), Monte Carlo frontier scoring (`frontier.py`), auth/JWT/storage injection (`auth.py`), DOM exploration (`interactions.py`), chatbot engagement (`chatbot.py`), and network entity harvesting (`interception.py`).
  - `core/execution/` separates multi-wave orchestration (`wave_manager.py`), adaptive follow-up reasoning (`adaptive_agent.py`), cross-test credential correlation (`intelligence.py`), and async throttling (`rate_limiter.py`).
- **Distributed Execution with Graceful Degradation**: A stateless FastAPI tier dispatches long-running crawls and attack waves to ARQ workers over Redis, while `AuditEventBus` fans out real-time logs across instances via Redis Pub/Sub with an in-memory ring-buffer for replay. When Redis is not configured, it seamlessly falls back to in-process execution.
- **Backpressure & Rate Control**: Outgoing HTTPX probes are wrapped in a per-audit async token-bucket limiter (`aiolimiter`) configured by `rate_limit_rps` to prevent target saturation.
- **Async Persistence & Migrations**: Built on SQLAlchemy 2.0 async sessions (`asyncpg` for PostgreSQL 16 in production, `aiosqlite` for local/CI) with explicit schema versioning via Alembic.
- **Automated Quality Gates**: CI enforces `ruff`, `black`, `mypy --strict`, `gitleaks` secret scanning, and `pytest` with an 85% coverage threshold.

## Repository Layout

```text
backend/
├── agents/          # LangGraph planner, policy gate, and audit state machine
├── api/             # FastAPI routers (audits, assets, graph, reports, auth, WS)
├── core/
│   ├── crawler/     # Modular Playwright SPA reconnaissance engine
│   ├── execution/   # Multi-wave test runner, intelligence & rate limiter
│   └── ...          # Scope validator, SSRF/IP guard, deduplicator, event bus
├── migrations/      # Alembic async database migrations
├── models/          # SQLAlchemy ORM models
├── reports/         # HTML & Markdown assessment report generator
├── schemas/         # Pydantic request/response contracts
├── security_tests/  # Modular API, Web, and Infra vulnerability probes
├── config.py        # Pydantic settings (env / Workload Identity)
├── database.py      # Async engine & session factory
├── main.py          # FastAPI app factory, CORS, lifespan
└── worker.py        # ARQ worker entrypoint & job enqueue helpers
```

## Quick Start

### Local Development
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r ../requirements.txt
playwright install chromium

# Configure environment & model provider credentials (see ../.env.example)
cp ../.env.example ../.env

uvicorn backend.main:app --reload --port 8000
```

### Database Migrations & Distributed Worker
```bash
alembic upgrade head
arq backend.worker.WorkerSettings   # requires PENTEST_REDIS_URL
```

### Docker Compose & Test Suite
```bash
docker compose up --build           # PostgreSQL 16, Redis 7, API, ARQ worker
pytest tests/ -v --cov=backend      # Full test suite + coverage report
```
