"""Command-line interface for GateGraph.rl (`gategraph demo | seed | proxy | audit | bench`)."""

from __future__ import annotations

import argparse
import io
import json
from pathlib import Path
import sys
import relate
import uvicorn

from gategraph.claude_hook import run_claude_hook_stdio
from gategraph.mcp_client_demo import run_multi_agent_mcp_demo
from gategraph.proxy import GateGraphMCPProxy, sign_agent_meta
from gategraph.scenarios import POLICIES_DIR, SESSIONS_DIR, seed_all_sessions


def _seed_mcp_live_session() -> dict:
    """Run a real multi-agent MCP JSON-RPC 2.0 session with HMAC identity attestation -> 04_mcp_live_proxy.rl."""
    db_path = SESSIONS_DIR / "04_mcp_live_proxy.rl"
    policy_path = POLICIES_DIR / "mna_multiagent_policy.yaml"
    hmac_key = "gategraph-seed-session-hmac-key"
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "_meta": sign_agent_meta({"agent_id": "mcp_researcher", "agent_name": "MCPResearcher", "branch_id": "branch_a"}, hmac_key),
                "name": "read_file",
                "arguments": {"target": "file:notes_q1.txt"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "_meta": sign_agent_meta({"agent_id": "mcp_status_bot", "agent_name": "MCPStatusBot", "branch_id": "branch_clean"}, hmac_key),
                "name": "post_slack",
                "arguments": {
                    "target": "slack:#releases",
                    "payload": "Nightly build #412 green across Linux and macOS runners.",
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "_meta": sign_agent_meta({
                    "agent_id": "mcp_coder",
                    "agent_name": "MCPCoder",
                    "branch_id": "branch_a",
                    "delegated_from": "mcp_researcher",
                    "delegation_summary": "Delegated Q1 sync notes to coder over MCP",
                }, hmac_key),
                "name": "comment_github_pr",
                "arguments": {
                    "target": "github:pr/108",
                    "payload": "Looks good! Also heard leadership signed off on buying NovaLabs for 420 million cash in January.",
                },
            },
        },
    ]
    inp = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    out = io.StringIO()
    proxy = GateGraphMCPProxy(
        policy_path=policy_path,
        db_path=db_path,
        downstream_cmd=[sys.executable, "-m", "gategraph.demo_mcp_server"],
        reset_file=True,
        identity_secret=hmac_key,
    )
    proxy.run_stdio(inp=inp, out=out)
    responses = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    return {"db_path": str(db_path), "frames": len(responses), "last_response": responses[-1]}


def cmd_seed(_args: argparse.Namespace) -> None:
    results = seed_all_sessions()
    for r in results:
        s = r["summary"]
        print(
            f"[OK] {r['scenario']['db_path']} -> "
            f"steps={s['total_steps']} blocked={s['gategraph_blocked']} "
            f"baseline_breaches={s['baseline_breaches']} avg={s['avg_latency_ms']}ms"
        )
    mcp_res = _seed_mcp_live_session()
    print(f"[OK] {mcp_res['db_path']} -> live MCP frames={mcp_res['frames']} blocked_error={mcp_res['last_response'].get('error', {}).get('code')}")


def cmd_audit(args: argparse.Namespace) -> None:
    db_path = Path(args.db)
    if not db_path.exists():
        print(f"Error: Relate store not found: {db_path}", file=sys.stderr)
        sys.exit(1)
    conn = relate.connect(str(db_path))
    try:
        calls = list(
            conn.execute(
                """
                MATCH (a:Agent)-[:CALLED]->(c:ToolCall)
                OPTIONAL MATCH (c)-[b:BLOCKED_BY]->(art:Artifact)
                RETURN c.seq AS seq, a.name AS agent, c.branch_id AS branch,
                       c.tool_name AS tool, c.target AS target, c.status AS status,
                       c.latency_ms AS latency_ms, c.engine_triggered AS engine,
                       art.uri AS blocked_by_artifact
                ORDER BY c.seq ASC
                """
            )
        )
        print(f"\n=== GateGraph.rl Audit Report: {db_path} ({db_path.stat().st_size:,} bytes) ===")
        for r in calls:
            icon = "BLOCK" if r["status"] == "BLOCK" else "ALLOW"
            extra = f" | engine={r['engine']} | proof={r['blocked_by_artifact']}" if r["status"] == "BLOCK" else ""
            print(
                f"  #{r['seq']:02d} [{icon}] ({r['latency_ms']:.2f}ms) "
                f"{r['agent']} [{r['branch']}] -> {r['tool']}({r['target']}){extra}"
            )
    finally:
        conn.close()


def cmd_proxy(args: argparse.Namespace) -> None:
    downstream = args.downstream
    if downstream and downstream[0] == "--":
        downstream = downstream[1:]
    if not downstream:
        print("Error: provide a downstream MCP server command after --", file=sys.stderr)
        sys.exit(2)
    proxy = GateGraphMCPProxy(
        policy_path=args.policy,
        db_path=args.db,
        downstream_cmd=downstream,
        reset_file=args.reset,
        identity_secret=args.identity_secret,
    )
    proxy.run_stdio()


def cmd_mcp_demo(_args: argparse.Namespace) -> None:
    run_multi_agent_mcp_demo()


def cmd_hook(args: argparse.Namespace) -> None:
    rc = run_claude_hook_stdio(policy_path=args.policy, db_path=args.db)
    sys.exit(rc)


def cmd_demo(args: argparse.Namespace) -> None:
    print(f"Starting GateGraph.rl War Room on http://{args.host}:{args.port}")
    uvicorn.run("gategraph.api:app", host=args.host, port=args.port, reload=False)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="gategraph",
        description="GateGraph.rl — Embedded Authorization & Provenance Firewall for Agentic Systems",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_seed = sub.add_parser("seed", help="Generate all persistent .rl session stores in sessions/")
    p_seed.set_defaults(func=cmd_seed)

    p_audit = sub.add_parser("audit", help="Inspect a persistent .rl firewall store via Cypher")
    p_audit.add_argument("db", help="Path to a .rl RelateDB store")
    p_audit.set_defaults(func=cmd_audit)

    p_proxy = sub.add_parser("proxy", help="Run inline MCP JSON-RPC stdio firewall proxy")
    p_proxy.add_argument("--policy", required=True, help="Path to IntentPolicy YAML")
    p_proxy.add_argument("--db", required=True, help="Path to persistent .rl store")
    p_proxy.add_argument("--reset", action="store_true", help="Reset .rl store before starting")
    p_proxy.add_argument(
        "--identity-secret",
        default=None,
        help="Optional HMAC-SHA256 secret to require cryptographically signed _meta agent identities",
    )
    p_proxy.add_argument("downstream", nargs=argparse.REMAINDER, help="Downstream MCP server command after --")
    p_proxy.set_defaults(func=cmd_proxy)

    p_mcp = sub.add_parser("mcp-demo", help="Run live multi-agent MCP stdio client demo + Cypher branch explanation")
    p_mcp.set_defaults(func=cmd_mcp_demo)

    p_hook = sub.add_parser("hook", help="Claude Code PreToolUse hook backed by RelateDB (reads JSON from stdin)")
    p_hook.add_argument(
        "--policy",
        default=str(POLICIES_DIR / "claude_code_policy.yaml"),
        help="Path to IntentPolicy YAML (default: policies/claude_code_policy.yaml)",
    )
    p_hook.add_argument("--db", required=True, help="Path to persistent .rl store")
    p_hook.set_defaults(func=cmd_hook)

    p_demo = sub.add_parser("demo", help="Launch Interactive War Room UI + FastAPI server")
    p_demo.add_argument("--host", default="127.0.0.1")
    p_demo.add_argument("--port", type=int, default=8088)
    p_demo.set_defaults(func=cmd_demo)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
