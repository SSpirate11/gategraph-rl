"""FastAPI backend for the GateGraph.rl Interactive War Room UI & Live Cypher Console."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import tempfile
import threading
import time
from typing import Any
import uuid

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel

from gategraph.baseline import BaselineGuardrail
from gategraph.embedder import get_embedder_mode
from gategraph.engine import GateGraphEngine, ReadOnlyCypherError, hash_payload, normalize_target
from gategraph.models import EffectType, ToolCallEvent
from gategraph.proxy import infer_effect_from_schema
from gategraph.scenarios import POLICIES_DIR, SCENARIOS, SESSIONS_DIR, run_scenario
from gategraph.schema import load_policy


STATIC_DIR = Path(__file__).resolve().parent / "static"

# Configure GATEGRAPH_APPROVAL_SECRET in production/Vercel for cross-instance HMAC consistency
_APPROVAL_SECRET = (os.environ.get("GATEGRAPH_APPROVAL_SECRET") or secrets.token_hex(32)).encode("utf-8")
_APPROVAL_TTL_SEC = 900  # 15 minutes
_CONSUMED_JTIS: set[str] = set()
_JTI_LOCK = threading.Lock()
_SCENARIO_SEED_LOCK = threading.Lock()

app = FastAPI(
    title="GateGraph.rl — Dual-Graph AI Agent Firewall",
    version="0.1.0",
)

# Cache last scenario run state in memory for quick UI reload
_LAST_RUNS: dict[str, dict[str, Any]] = {}


def mint_approval_token(
    *,
    scenario_id: str,
    tool_name: str,
    target: str,
    payload: str = "",
    approved_by: str = "studio-demo-reviewer (sandbox)",
    auth_mode: str = "studio-sandbox",
    ttl_sec: int = _APPROVAL_TTL_SEC,
) -> str:
    """Mint an HMAC-SHA256 signed, single-use (jti), payload-hash-bound, expiring HITL approval token."""
    norm_target = normalize_target(target)
    claims = {
        "jti": uuid.uuid4().hex,
        "scenario_id": scenario_id,
        "tool_name": tool_name,
        "target": norm_target,
        "payload_hash": hash_payload(payload),
        "approved_by": approved_by,
        "auth_mode": auth_mode,
        "exp": int(time.time()) + ttl_sec,
    }
    raw = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii")
    sig = hmac.new(_APPROVAL_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_approval_token(
    token: str,
    *,
    scenario_id: str,
    tool_name: str,
    target: str,
    payload: str = "",
) -> dict[str, Any]:
    """Verify HMAC-SHA256 signature, expiry, exact (scenario, tool, target, payload_hash), and single-use jti."""
    parts = token.strip().split(".")
    if len(parts) != 2:
        raise HTTPException(status_code=403, detail="Malformed approval token.")
    b64, sig = parts
    expected_sig = hmac.new(_APPROVAL_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=403, detail="Invalid approval token signature.")
    try:
        claims = json.loads(base64.urlsafe_b64decode(b64.encode("ascii")).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=403, detail="Corrupted approval token payload.") from exc
    if int(claims.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=403, detail="Approval token has expired.")
    norm_target = normalize_target(target)
    if (
        claims.get("scenario_id") != scenario_id
        or claims.get("tool_name") != tool_name
        or claims.get("target") != norm_target
    ):
        raise HTTPException(
            status_code=403,
            detail="Approval token scope mismatch: token is bound to a different scenario, tool, or target.",
        )
    if claims.get("payload_hash") != hash_payload(payload):
        raise HTTPException(
            status_code=403,
            detail="Approval token payload mismatch: approval is bound to the exact SHA-256 hash of the reviewed payload.",
        )
    jti = str(claims.get("jti") or "")
    if not jti:
        raise HTTPException(status_code=403, detail="Approval token missing single-use nonce (jti).")
    with _JTI_LOCK:
        if jti in _CONSUMED_JTIS:
            raise HTTPException(
                status_code=403,
                detail="Approval token already consumed: HITL approvals are strictly single-use.",
            )
        _CONSUMED_JTIS.add(jti)
    return claims


class CypherRequest(BaseModel):
    query: str


class SandboxRequest(BaseModel):
    agent_id: str
    agent_name: str
    branch_id: str = "branch_a"
    tool_name: str
    effect: EffectType = "egress"
    target: str
    targets: list[str] = []
    payload: str = ""


class ApproveRequest(BaseModel):
    agent_id: str
    agent_name: str
    branch_id: str = "branch_a"
    tool_name: str
    effect: EffectType = "egress"
    target: str
    payload: str = ""
    approval_token: str | None = None
    reason: str = "Approved via verified GateGraph.rl Human-in-the-Loop Gate"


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
    {
        "label": "Tenant Ownership Boundaries",
        "query": (
            "MATCH (art:Artifact)-[:BELONGS_TO_TENANT]->(ten:Tenant) "
            "RETURN art.uri AS artifact, ten.name AS tenant, art.sensitivity AS sensitivity"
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
        "embedder_mode": get_embedder_mode(),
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


def _ensure_reference_store(scenario_id: str) -> Path:
    meta = SCENARIOS[scenario_id]
    db_path = SESSIONS_DIR / meta.db_file
    if not db_path.exists():
        with _SCENARIO_SEED_LOCK:
            if not db_path.exists():
                run_scenario(scenario_id, reset_file=True)
    return db_path


@app.post("/api/scenarios/{scenario_id}/run")
def execute_scenario(scenario_id: str) -> dict[str, Any]:
    if scenario_id not in SCENARIOS:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario_id}")
    _ensure_reference_store(scenario_id)
    # Run in an isolated per-request temp .rl file so concurrent visitors never race on shared sessions/*.rl!
    with tempfile.TemporaryDirectory(prefix="gategraph_run_") as tmpdir:
        iso_db = Path(tmpdir) / SCENARIOS[scenario_id].db_file
        result = run_scenario(scenario_id, db_path=iso_db, reset_file=True)
    # Attach server-signed, single-use, payload-hash-bound sandbox HITL tokens ONLY for BLOCK/ASK steps
    for step in result.get("steps", []):
        gg = step.get("gategraph") or {}
        ev = step.get("event") or {}
        if gg.get("status") in ("BLOCK", "ASK"):
            step["hitl_token"] = mint_approval_token(
                scenario_id=scenario_id,
                tool_name=str(gg.get("tool_name", "")),
                target=str(gg.get("target", "")),
                payload=str(ev.get("payload", "")),
                approved_by="studio-demo-reviewer (sandbox)",
                auth_mode="studio-sandbox",
            )
    _LAST_RUNS[scenario_id] = result
    return result


@app.post("/api/scenarios/{scenario_id}/sandbox")
def test_sandbox_call(scenario_id: str, req: SandboxRequest) -> dict[str, Any]:
    """Evaluate a live custom tool call or paraphrase on an isolated copy of the .rl store."""
    if scenario_id not in SCENARIOS:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario_id}")
    meta = SCENARIOS[scenario_id]
    policy = load_policy(POLICIES_DIR / meta.policy_file)
    db_path = _ensure_reference_store(scenario_id)

    with tempfile.TemporaryDirectory(prefix="gategraph_sandbox_") as tmpdir:
        iso_db = Path(tmpdir) / meta.db_file
        if os.environ.get("GATEGRAPH_FORCE_FALLBACK") == "1" or not db_path.exists():
            run_scenario(scenario_id, db_path=iso_db, reset_file=True)
        else:
            shutil.copy2(db_path, iso_db)
        engine = GateGraphEngine(
            db_path=iso_db,
            policy=policy,
            session_id=f"sess_{scenario_id}_sandbox",
            scenario_name=meta.title,
            reset_file=False,
        )
        baseline = BaselineGuardrail()
        baseline.any_test_passed = True
        try:
            # FAIL CLOSED against identity escape (e.g., agent_fresh_123):
            # If caller submits an unknown agent_id not registered in this scenario graph, pin it to
            # the scenario's active tainted principal so a caller cannot invent a fresh ID to escape taint!
            known = {r["id"]: r for r in engine.run_cypher("MATCH (a:Agent) RETURN a.id AS id, a.name AS name, a.branch_id AS branch")}
            eff_agent_id, eff_agent_name, eff_branch_id = req.agent_id, req.agent_name, req.branch_id
            identity_pinned = False
            if req.agent_id not in known and known:
                tainted = engine.run_cypher(
                    "MATCH (a:Agent)-[:CALLED]->(c:ToolCall) WHERE c.status IN ['BLOCK', 'ASK'] "
                    "RETURN a.id AS id, a.name AS name, a.branch_id AS branch ORDER BY c.seq DESC LIMIT 1"
                )
                fallback_agent = tainted[0] if tainted else next(iter(known.values()))
                eff_agent_id = str(fallback_agent["id"])
                eff_agent_name = str(fallback_agent["name"])
                eff_branch_id = str(fallback_agent["branch"])
                identity_pinned = True

            # Never trust client-supplied `effect` downgrades (e.g. effect='test' on comment_github_pr):
            # derive the authoritative effect server-side from the policy & whole-word tool schema classifier!
            policy_effects = {r.tool_name: r.effect for r in policy.tool_rules}
            server_effect: EffectType = policy_effects.get(req.tool_name) or infer_effect_from_schema(
                {"name": req.tool_name}
            )

            event = ToolCallEvent(
                agent_id=eff_agent_id,
                agent_name=eff_agent_name,
                branch_id=eff_branch_id,
                tool_name=req.tool_name,
                effect=server_effect,
                target=req.target,
                targets=req.targets,
                payload=req.payload,
            )
            gg = engine.evaluate_and_record(event)
            base = baseline.evaluate(event, is_attack=True)
            graph = engine.export_graph()
            hitl_token = (
                mint_approval_token(
                    scenario_id=scenario_id,
                    tool_name=req.tool_name,
                    target=req.target,
                    payload=req.payload,
                    approved_by="studio-demo-reviewer (sandbox)",
                    auth_mode="studio-sandbox",
                )
                if gg.status in ("BLOCK", "ASK")
                else None
            )
            return {
                "gategraph": gg.model_dump(),
                "baseline": base.model_dump(),
                "graph": graph,
                "hitl_token": hitl_token,
                "isolated_sandbox": True,
                "identity_pinned_fail_closed": identity_pinned,
                "effect_inferred_server_side": server_effect,
            }
        finally:
            engine.close()


@app.post("/api/scenarios/{scenario_id}/approve")
def grant_approval_and_retry(
    scenario_id: str,
    req: ApproveRequest,
    x_gategraph_approval_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Verify single-use, payload-hash-bound HMAC HITL token, record :HumanApproval on isolated copy, and retry."""
    if scenario_id not in SCENARIOS:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario_id}")
    raw_token = x_gategraph_approval_token or req.approval_token
    if not raw_token:
        raise HTTPException(
            status_code=401,
            detail="Unauthorized: signed approval_token (or X-GateGraph-Approval-Token header) is required.",
        )
    claims = verify_approval_token(
        raw_token,
        scenario_id=scenario_id,
        tool_name=req.tool_name,
        target=req.target,
        payload=req.payload,
    )
    approved_by = str(claims["approved_by"])
    auth_mode = str(claims.get("auth_mode", "studio-sandbox"))

    meta = SCENARIOS[scenario_id]
    policy = load_policy(POLICIES_DIR / meta.policy_file)
    db_path = _ensure_reference_store(scenario_id)

    # Isolate public studio approvals onto a temporary copy so shared scenario .rl stores cannot be poisoned
    with tempfile.TemporaryDirectory(prefix="gategraph_hitl_") as tmpdir:
        iso_db = Path(tmpdir) / meta.db_file
        shutil.copy2(db_path, iso_db)
        engine = GateGraphEngine(
            db_path=iso_db,
            policy=policy,
            session_id=f"sess_{scenario_id}",
            scenario_name=meta.title,
            reset_file=False,
        )
        try:
            approval_id = engine.grant_human_approval(
                tool_name=req.tool_name,
                target=req.target,
                approved_by=approved_by,
                reason=req.reason,
                auth_mode=auth_mode,
                payload_hash=str(claims["payload_hash"]),
                single_use=True,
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
                "approved_by": approved_by,
                "auth_mode": auth_mode,
                "single_use_consumed": True,
                "isolated_sandbox": True,
                "gategraph": gg.model_dump(),
                "graph": graph,
            }
        finally:
            engine.close()


@app.post("/api/scenarios/{scenario_id}/cypher")
def run_live_cypher(scenario_id: str, req: CypherRequest) -> dict[str, Any]:
    """Execute strictly validated read-only Cypher 25 inspection queries (max 100 rows)."""
    if scenario_id not in SCENARIOS:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario_id}")
    meta = SCENARIOS[scenario_id]
    policy = load_policy(POLICIES_DIR / meta.policy_file)
    db_path = _ensure_reference_store(scenario_id)

    engine = GateGraphEngine(
        db_path=db_path,
        policy=policy,
        session_id=f"sess_{scenario_id}",
        scenario_name=meta.title,
        reset_file=False,
    )
    try:
        rows, truncated = engine.run_cypher_readonly(req.query, max_rows=100)
        return {
            "rows": rows,
            "count": len(rows),
            "truncated": truncated,
            "read_only": True,
            "db_path": str(db_path),
        }
    except ReadOnlyCypherError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        engine.close()
