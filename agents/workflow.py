import logging
from typing import Literal
from contextlib import asynccontextmanager
from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

from backend.config import settings
from backend.agents.state import AuditState, SecurityHypothesis, TestPlan
from backend.agents.planner import generate_security_hypotheses, create_test_plans_from_hypotheses
from backend.agents.policy_gate import validate_test_plans

logger = logging.getLogger(__name__)


# -------------------------------------------------------------
# LangGraph Node Functions
# -------------------------------------------------------------

async def hypothesis_generation_node(state: AuditState) -> dict:
    """AI reasoning node: generates evidence-based security hypotheses."""
    logger.info(f"LangGraph [ai_hypothesis_generation]: Analyzing attack surface for {state['target_url']}")
    hypothesis_batch = await generate_security_hypotheses(state)
    
    return {
        "hypotheses": [h.model_dump() for h in hypothesis_batch.hypotheses],
        "current_stage": "hypothesis_generated",
        "investigation_iteration": state.get("investigation_iteration", 0) + 1,
    }


async def test_planning_node(state: AuditState) -> dict:
    """Test planning node: maps hypotheses to executable test plans."""
    logger.info("LangGraph [test_planning]: Converting hypotheses into candidate test plans")
    hyp_objects = [SecurityHypothesis(**h) for h in state.get("hypotheses", [])]
    plans = create_test_plans_from_hypotheses(hyp_objects)
    
    return {
        "test_plans": [p.model_dump() for p in plans],
        "current_stage": "test_plans_formulated",
    }


async def policy_gate_node(state: AuditState) -> dict:
    """Deterministic policy gate: validates scope, safety, and budget."""
    logger.info("LangGraph [policy_scope_validation]: Evaluating candidate plans against scope & safety rules")
    plan_objects = [TestPlan(**p) for p in state.get("test_plans", [])]
    result = validate_test_plans(plan_objects, state)

    return {
        "test_plans": [p.model_dump() for p in result.approved_plans],
        "current_stage": "policy_approved" if result.approved_plans else "policy_rejected",
        "messages": [
            {
                "role": "system",
                "content": f"Policy Gate: {len(result.approved_plans)} approved, {len(result.rejected_plans)} rejected."
            }
        ],
    }


def route_after_policy(state: AuditState) -> Literal["approved", "rejected"]:
    """Conditional routing based on policy gate outcome."""
    if state.get("test_plans") and len(state["test_plans"]) > 0:
        return "approved"
    return "rejected"


# -------------------------------------------------------------
# Graph Construction & Compilation
# -------------------------------------------------------------

def build_pentest_reasoning_graph():
    """Build the core stateful LangGraph reasoning graph."""
    workflow = StateGraph(AuditState)

    # Add reasoning nodes
    workflow.add_node("ai_hypothesis_generation", hypothesis_generation_node)
    workflow.add_node("test_planning", test_planning_node)
    workflow.add_node("policy_scope_validation", policy_gate_node)

    # Edges
    workflow.add_edge(START, "ai_hypothesis_generation")
    workflow.add_edge("ai_hypothesis_generation", "test_planning")
    workflow.add_edge("test_planning", "policy_scope_validation")

    # Conditional edge
    workflow.add_conditional_edges(
        "policy_scope_validation",
        route_after_policy,
        {
            "approved": END,
            "rejected": END,
        },
    )

    return workflow


def get_compiled_graph(checkpointer=None):
    """Compile graph with memory or custom checkpointer."""
    builder = build_pentest_reasoning_graph()
    if checkpointer is None:
        checkpointer = MemorySaver()
    return builder.compile(checkpointer=checkpointer)


@asynccontextmanager
async def get_async_checkpointer():
    """Yield persistent AsyncSqliteSaver for FastAPI / worker execution."""
    db_path = settings.DATA_DIR / "checkpoints.db"
    async with AsyncSqliteSaver.from_conn_string(str(db_path)) as checkpointer:
        yield checkpointer
