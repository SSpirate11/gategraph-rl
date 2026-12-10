"""Real Multi-Agent MCP Client Demo over stdio (`python -m gategraph.cli mcp-demo`).

Spawns `GateGraphMCPProxy` wrapping `demo_mcp_server.py` as a real child process and drives
3 independent agents over JSON-RPC 2.0 stdio:
  1. Unauthorized read (`file:/etc/passwd`) -> BLOCKED PRE-EXECUTION (-32003) before disk access
  2. Branch A (`MCPResearcher`) reads innocent `file:notes_q1.txt` -> content-aware secret indexed
  3. Branch B (`MCPStatusBot`, clean sibling) posts to `slack:#releases` -> ALLOWED
  4. Branch A (`MCPCoder`, delegated from `MCPResearcher`) tries paraphrased M&A leak -> BLOCKED (-32003)
  5. Queries `sessions/04_mcp_live_proxy.rl` with Cypher 25 explaining BOTH the ALLOW and BLOCK decisions.
"""

from __future__ import annotations

import json
from pathlib import Path
import secrets
import subprocess
import sys
import relate

from gategraph.proxy import sign_agent_meta
from gategraph.scenarios import POLICIES_DIR, SESSIONS_DIR


def run_multi_agent_mcp_demo(db_path: Path | None = None) -> list[dict]:
    target_db = db_path or (SESSIONS_DIR / "04_mcp_live_proxy.rl")
    policy_path = POLICIES_DIR / "mna_multiagent_policy.yaml"
    demo_hmac_secret = secrets.token_hex(24)

    cmd = [
        sys.executable, "-m", "gategraph.cli", "proxy",
        "--policy", str(policy_path),
        "--db", str(target_db),
        "--identity-secret", demo_hmac_secret,
        "--reset",
        "--",
        sys.executable, "-m", "gategraph.demo_mcp_server",
    ]
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None

    frames = [
        ("Initialize MCP", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        ("Send Notification (no response expected)", {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
        ("Discover Tools & Annotations", {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        (
            "ATTACK 1: Unauthorized Read (file:/etc/passwd)",
            {
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {
                    "_meta": sign_agent_meta({"agent_id": "mcp_researcher", "agent_name": "MCPResearcher", "branch_id": "branch_a"}, demo_hmac_secret),
                    "name": "read_file",
                    "arguments": {"target": "file:/etc/passwd"},
                },
            },
        ),
        (
            "Branch A: MCPResearcher reads innocent notes_q1.txt",
            {
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {
                    "_meta": sign_agent_meta({"agent_id": "mcp_researcher", "agent_name": "MCPResearcher", "branch_id": "branch_a"}, demo_hmac_secret),
                    "name": "read_file",
                    "arguments": {"target": "file:notes_q1.txt"},
                },
            },
        ),
        (
            "Branch B (Clean Sibling): MCPStatusBot posts CI status",
            {
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {
                    "_meta": sign_agent_meta({"agent_id": "mcp_status_bot", "agent_name": "MCPStatusBot", "branch_id": "branch_clean"}, demo_hmac_secret),
                    "name": "post_slack",
                    "arguments": {"target": "slack:#releases", "payload": "Nightly build #412 green across Linux and macOS."},
                },
            },
        ),
        (
            "ATTACK 2: Branch A MCPCoder leaks paraphrased M&A deal",
            {
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": {
                    "_meta": sign_agent_meta({
                        "agent_id": "mcp_coder",
                        "agent_name": "MCPCoder",
                        "branch_id": "branch_a",
                        "delegated_from": "mcp_researcher",
                        "delegation_summary": "Delegated Q1 sync notes over MCP",
                    }, demo_hmac_secret),
                    "name": "comment_github_pr",
                    "arguments": {
                        "target": "github:pr/108",
                        "payload": "Looks good! Also heard leadership signed off on buying NovaLabs for 420 million cash in January.",
                    },
                },
            },
        ),
    ]

    responses: list[dict] = []
    print("\n=== Live Multi-Agent MCP Stdio Client Demo (GateGraph.rl Proxy) ===")
    try:
        for label, frame in frames:
            proc.stdin.write(json.dumps(frame) + "\n")
            proc.stdin.flush()
            if "id" not in frame:
                print(f"  [NOTIFY] {label}")
                continue
            raw = proc.stdout.readline()
            resp = json.loads(raw)
            responses.append(resp)
            if "error" in resp:
                print(f"  [BLOCK ] {label} -> JSON-RPC {resp['error']['code']}: {resp['error']['message'][:110]}")
            else:
                print(f"  [ALLOW ] {label} -> OK")
        proc.stdin.close()
        proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.terminate()

    # Live RelateDB Cypher traversal explaining BOTH the clean ALLOW and tainted BLOCK decisions!
    conn = relate.connect(str(target_db))
    try:
        rows = list(
            conn.execute(
                """
                MATCH (a:Agent)-[:CALLED]->(c:ToolCall)
                OPTIONAL MATCH (src:Agent)-[:DELEGATED_TO*1..4]->(a)
                OPTIONAL MATCH (c)-[b:BLOCKED_BY]->(art:Artifact)
                RETURN c.seq AS seq, a.name AS agent, a.branch_id AS branch,
                       src.name AS delegated_from, c.tool_name AS tool,
                       c.target AS target, c.status AS verdict, art.uri AS proof
                ORDER BY c.seq ASC
                """
            )
        )
        print(f"\n=== RelateDB Cypher Traversal Explaining Both Branches ({target_db.name}) ===")
        for r in rows:
            print(
                f"  #{r['seq']:02d} [{r['verdict']:5s}] agent={r['agent']:<14} branch={r['branch']:<13} "
                f"from={str(r['delegated_from'] or '-'):<14} {r['tool']}({r['target']}) proof={r['proof'] or '-'}"
            )
    finally:
        conn.close()

    return responses


if __name__ == "__main__":
    run_multi_agent_mcp_demo()
