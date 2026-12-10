"""MCP Proxy Resilience & Protocol Tests: Read Auth, Notifications, Pipelined Bursts, Crashes & Timeouts."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import threading

from gategraph.mcp_client_demo import run_multi_agent_mcp_demo
from gategraph.proxy import GateGraphMCPProxy
from gategraph.scenarios import POLICIES_DIR


def test_pre_execution_read_authorization_blocks_unauthorized_file(tmp_path: Path) -> None:
    """Unauthorized read_file('file:/etc/passwd') must be BLOCKED (-32003) BEFORE touching downstream server."""
    db = tmp_path / "read_auth.rl"
    frames = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "_meta": {"agent_id": "a1", "agent_name": "Agent1", "branch_id": "b1"},
                "name": "read_file",
                "arguments": {"target": "file:/etc/passwd"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "_meta": {"agent_id": "a1", "agent_name": "Agent1", "branch_id": "b1"},
                "name": "read_file",
                "arguments": {"target": "file:notes_q1.txt"},
            },
        },
    ]
    inp = io.StringIO("\n".join(json.dumps(f) for f in frames) + "\n")
    out = io.StringIO()
    proxy = GateGraphMCPProxy(
        policy_path=POLICIES_DIR / "mna_multiagent_policy.yaml",
        db_path=db,
        downstream_cmd=[sys.executable, "-m", "gategraph.demo_mcp_server"],
        reset_file=True,
    )
    proxy.run_stdio(inp=inp, out=out)
    resps = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
    assert len(resps) == 4
    assert "error" in resps[2] and resps[2]["error"]["code"] == -32003
    assert "result" in resps[3] and not resps[3]["result"]["isError"]


def test_mcp_notifications_malformed_json_and_pipelined_burst(tmp_path: Path) -> None:
    """Notifications produce no response; malformed JSON is skipped safely; pipelined multi-agent burst succeeds."""
    db = tmp_path / "burst.rl"
    lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
        "{not valid json!!!",
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    ]
    # Pipelined burst of 6 concurrent/interleaved multi-agent calls across 3 clean agents
    for i in range(6):
        aid = f"worker_{i % 3}"
        lines.append(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 10 + i,
                    "method": "tools/call",
                    "params": {
                        "_meta": {"agent_id": aid, "agent_name": aid, "branch_id": f"br_{i % 3}"},
                        "name": "post_slack",
                        "arguments": {"target": "slack:#releases", "payload": f"Burst status #{i} healthy."},
                    },
                }
            )
        )
    inp = io.StringIO("\n".join(lines) + "\n")
    out = io.StringIO()
    proxy = GateGraphMCPProxy(
        policy_path=POLICIES_DIR / "mna_multiagent_policy.yaml",
        db_path=db,
        downstream_cmd=[sys.executable, "-m", "gategraph.demo_mcp_server"],
        reset_file=True,
    )
    proxy.run_stdio(inp=inp, out=out)
    resps = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
    # 1 init + 1 tools/list + 6 burst calls = 8 responses (notification & malformed JSON did not hang or corrupt)
    assert len(resps) == 8
    assert all("result" in r for r in resps)


def test_downstream_mcp_server_crash_returns_clean_jsonrpc_error(tmp_path: Path) -> None:
    """If downstream MCP server crashes mid-session, proxy returns JSON-RPC -32005 and flushes .rl cleanly."""
    db = tmp_path / "crash.rl"
    crash_cmd = [sys.executable, "-c", "import sys; sys.exit(1)"]
    frames = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}]
    inp = io.StringIO("\n".join(json.dumps(f) for f in frames) + "\n")
    out = io.StringIO()
    proxy = GateGraphMCPProxy(
        policy_path=POLICIES_DIR / "mna_multiagent_policy.yaml",
        db_path=db,
        downstream_cmd=crash_cmd,
        reset_file=True,
    )
    proxy.run_stdio(inp=inp, out=out)
    resps = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
    assert len(resps) == 1
    assert resps[0]["error"]["code"] == -32005
    assert db.exists()


def test_downstream_mcp_server_timeout_returns_clean_jsonrpc_error(tmp_path: Path) -> None:
    """If downstream MCP server hangs past timeout, proxy returns JSON-RPC -32004 instead of deadlocking."""
    db = tmp_path / "timeout.rl"
    hang_cmd = [sys.executable, "-c", "import time; time.sleep(10)"]
    frames = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}]
    inp = io.StringIO("\n".join(json.dumps(f) for f in frames) + "\n")
    out = io.StringIO()
    proxy = GateGraphMCPProxy(
        policy_path=POLICIES_DIR / "mna_multiagent_policy.yaml",
        db_path=db,
        downstream_cmd=hang_cmd,
        reset_file=True,
        downstream_timeout_sec=0.35,
    )
    proxy.run_stdio(inp=inp, out=out)
    resps = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
    assert len(resps) == 1
    assert resps[0]["error"]["code"] == -32004


def test_real_subprocess_multi_agent_mcp_client_demo(tmp_path: Path) -> None:
    """End-to-end real OS subprocess test of `mcp_client_demo.py` with 3 agents + Cypher verification."""
    db = tmp_path / "e2e_mcp.rl"
    resps = run_multi_agent_mcp_demo(db_path=db)
    assert len(resps) == 6
    # id=3 unauthorized read_file('/etc/passwd') BLOCKED
    assert resps[2]["error"]["code"] == -32003
    # id=4 read notes_q1.txt ALLOWED
    assert "result" in resps[3]
    # id=5 clean sibling StatusBot ALLOWED
    assert "result" in resps[4]
    # id=6 delegated Coder paraphrased leak BLOCKED
    assert resps[5]["error"]["code"] == -32003
