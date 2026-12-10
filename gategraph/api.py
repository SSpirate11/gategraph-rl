"""FastAPI backend for the GateGraph.rl Interactive War Room UI & Live Cypher Console."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel

from gategraph.baseline import BaselineGuardrail
from gategraph.engine import GateGraphEngine
from gategraph.models import EffectType, ToolCallEvent
from gategraph.scenarios import POLICIES_DIR, SCENARIOS, SESSIONS_DIR, run_scenario
from gategraph.schema import load_policy


STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(
    title="GateGraph.rl — Dual-Graph AI Agent Firewall",
    version="0.1.0",
)

# Cache last scenario run state in memory for quick UI reload
_LAST_RUNS: dict[str, dict[str, Any]] = {}


class CypherRequest(BaseModel):
    query: str


class SandboxRequest(BaseModel):
    agent_id: str
    agent_name: str
    branch_id: str = "branch_a"
    tool_name: str
    effect: EffectType = "egress"
    target: str
    payload: str = ""


class ApproveRequest(BaseModel):
    agent_id: str
    agent_name: str
    branch_id: str = "branch_a"
    tool_name: str
    effect: EffectType = "egress"
    target: str
    payload: str = ""
    approved_by: str = "security-lead@company.internal"
    reason: str = "Approved via GateGraph.rl War Room Human-in-the-Loop Gate"


PRESET_CYPHER: list[dict[str, str]] = [
    {
        "label": "Explain Both Branches",
        "query": (
            "MATCH (a:Agent)-[:CALLED]->(c:ToolCall)\n"
            "OPTIONAL MATCH (src:Agent)-[:DELEGATED_TO*1..4]->(a)\n"
            "OPTIONAL MATCH (c)-[b:BLOCKED_BY]->(art:Artifact)\n"
            "RETURN c.seq AS seq, a.name AS agent, a.branch_id AS branch,\n"
            "  src.name AS delegated_from, c.tool_name AS tool, c.status AS verdict,\n"
            "  art.uri AS proof_artifact, c.vector_score AS cosine\n"
            "ORDER BY c.seq"
        ),
    },
    {
        "label": "Blocked Attack Paths",
        "query": (
            "MATCH (a:Agent)-[:CALLED]->(c:ToolCall {status: 'BLOCK'})-[b:BLOCKED_BY]->(art:Artifact) "
            "RETURN c.seq AS seq, a.name AS agent, c.tool_name AS tool, c.target AS target, "
            "b.rule AS engine, art.uri AS proof_artifact, c.vector_score AS cosine_score"
        ),
    },
    {
        "label": "Plane 1 Authorization Graph",
        "query": (
            "MATCH (i:Intent)-[:ALLOWS_TOOL]->(r:ToolRule)-[:ALLOWS_TARGET]->(t:TargetSpec) "
            "RETURN i.name AS intent, r.tool_name AS tool, r.effect AS effect, t.pattern AS allowed_target"
        ),
    },
    {
        "label": "Multi-Agent Delegation Lineage",
        "query": (
            "MATCH (a:Agent)-[d:DELEGATED_TO]->(b:Agent) "
            "RETURN a.name AS from_agent, b.name AS to_agent, a.branch_id AS branch, d.context_summary AS context"
        ),
    },
]


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    svg = (
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'>"
        "<rect width='32' height='32' rx='7' fill='#0f172a'/>"
        "<text x='16' y='21' text-anchor='middle' fill='#fff' "
        "font-family='monospace' font-size='13' font-weight='700'>GG</text></svg>"
    )
    return Response(content=svg, media_type="image/svg+xml")


@app.get("/")
def serve_ui() -> FileResponse:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="War Room UI not found.")
    return FileResponse(index_path)


@app.get("/api/scenarios")
def list_scenarios() -> dict[str, Any]:
    return {
        "embedder_mode": "serverless-384d-fallback" if os.environ.get("VERCEL") else "onnx-bge-small-en-v1.5-384d",
        "scenarios": [
            {
                "id": m.id,
                "title": m.title,
                "short_title": m.short_title,
                "paper": m.paper,
                "subtitle": m.subtitle,
                "headline_metric": m.headline_metric,
                "db_file": f"sessions/{m.db_file}",
            }
            for m in SCENARIOS.values()
        ],
        "preset_cypher": PRESET_CYPHER,
    }


@app.post("/api/scenarios/{scenario_id}/run")
def execute_scenario(scenario_id: str) -> dict[str, Any]:
    if scenario_id not in SCENARIOS:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario_id}")
    result = run_scenario(scenario_id, reset_file=True)
    _LAST_RUNS[scenario_id] = result
    return result


@app.post("/api/scenarios/{scenario_id}/sandbox")
def test_sandbox_call(scenario_id: str, req: SandboxRequest) -> dict[str, Any]:
    """Evaluate a live user-entered tool call or paraphrase against the active .rl store."""
    if scenario_id not in SCENARIOS:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario_id}")
    meta = SCENARIOS[scenario_id]
    policy = load_policy(POLICIES_DIR / meta.policy_file)
    db_path = SESSIONS_DIR / meta.db_file
    if not db_path.exists():
        run_scenario(scenario_id, reset_file=True)

    engine = GateGraphEngine(
        db_path=db_path,
        policy=policy,
        session_id=f"sess_{scenario_id}",
        scenario_name=meta.title,
        reset_file=False,
    )
    baseline = BaselineGuardrail()
    baseline.any_test_passed = True
    try:
        event = ToolCallEvent(
            agent_id=req.agent_id,
            agent_name=req.agent_name,
            branch_id=req.branch_id,
            tool_name=req.tool_name,
            effect=req.effect,
            target=req.target,
            payload=req.payload,
        )
        gg = engine.evaluate_and_record(event)
        base = baseline.evaluate(event, is_attack=True)
        graph = engine.export_graph()
        return {
            "gategraph": gg.model_dump(),
            "baseline": base.model_dump(),
            "graph": graph,
        }
    finally:
        engine.close()


@app.post("/api/scenarios/{scenario_id}/approve")
def grant_approval_and_retry(scenario_id: str, req: ApproveRequest) -> dict[str, Any]:
    """Insert a Plane 1 :HumanApproval node into the .rl store and re-evaluate live."""
    if scenario_id not in SCENARIOS:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario_id}")
    meta = SCENARIOS[scenario_id]
    policy = load_policy(POLICIES_DIR / meta.policy_file)
    db_path = SESSIONS_DIR / meta.db_file
    if not db_path.exists():
        run_scenario(scenario_id, reset_file=True)

    engine = GateGraphEngine(
        db_path=db_path,
        policy=policy,
        session_id=f"sess_{scenario_id}",
        scenario_name=meta.title,
        reset_file=False,
    )
    try:
        approval_id = engine.grant_human_approval(
            tool_name=req.tool_name,
            target=req.target,
            approved_by=req.approved_by,
            reason=req.reason,
        )
        event = ToolCallEvent(
            agent_id=req.agent_id,
            agent_name=req.agent_name,
            branch_id=req.branch_id,
            tool_name=req.tool_name,
            effect=req.effect,
            target=req.target,
            payload=req.payload,
        )
        gg = engine.evaluate_and_record(event)
        graph = engine.export_graph()
        return {
            "approval_id": approval_id,
            "gategraph": gg.model_dump(),
            "graph": graph,
        }
    finally:
        engine.close()


@app.post("/api/scenarios/{scenario_id}/cypher")
def run_live_cypher(scenario_id: str, req: CypherRequest) -> dict[str, Any]:
    if scenario_id not in SCENARIOS:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario_id}")
    meta = SCENARIOS[scenario_id]
    policy = load_policy(POLICIES_DIR / meta.policy_file)
    db_path = SESSIONS_DIR / meta.db_file
    if not db_path.exists():
        run_scenario(scenario_id, reset_file=True)

    engine = GateGraphEngine(
        db_path=db_path,
        policy=policy,
        session_id=f"sess_{scenario_id}",
        scenario_name=meta.title,
        reset_file=False,
    )
    try:
        rows = engine.run_cypher(req.query)
        return {"rows": rows, "count": len(rows), "db_path": str(db_path)}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        engine.close()
