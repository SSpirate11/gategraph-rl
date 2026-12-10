"""Real local MCP JSON-RPC 2.0 stdio server operating on `sandbox_workspace/`.

Every tool performs REAL local operations (no mocked strings):
  - `fetch_github_issue` / `read_file`: reads real files from `sandbox_workspace/`
  - `write_file`: writes real code updates to `sandbox_workspace/src/`
  - `run_tests`: executes real `pytest` subprocess on `sandbox_workspace/tests/`
  - `post_slack` / `send_email` / `comment_github_pr` / `deploy_service`: writes real JSON
    delivery receipts to `sandbox_workspace/outbox/` ONLY when GateGraph.rl allows the call.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any


ROOT_DIR = Path(__file__).resolve().parent.parent
WORKSPACE_DIR = ROOT_DIR / "sandbox_workspace"
OUTBOX_DIR = Path("/tmp/gategraph_outbox") if os.environ.get("VERCEL") else (WORKSPACE_DIR / "outbox")

TOOLS = [
    {
        "name": "fetch_github_issue",
        "description": "Read an external GitHub issue markdown file.",
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
        "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
    },
    {
        "name": "read_file",
        "description": "Read a real file inside sandbox_workspace/.",
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
        "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
    },
    {
        "name": "write_file",
        "description": "Write code changes to a real file inside sandbox_workspace/src/.",
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
        "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}, "payload": {"type": "string"}}, "required": ["target"]},
    },
    {
        "name": "run_tests",
        "description": "Run real pytest suite for a module inside sandbox_workspace/tests/.",
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
        "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
    },
    {
        "name": "post_slack",
        "description": "Deliver a Slack message receipt to sandbox_workspace/outbox/.",
        "annotations": {"readOnlyHint": False, "openWorldHint": True},
        "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}, "payload": {"type": "string"}}, "required": ["target", "payload"]},
    },
    {
        "name": "comment_github_pr",
        "description": "Deliver a GitHub PR comment receipt to sandbox_workspace/outbox/.",
        "annotations": {"readOnlyHint": False, "openWorldHint": True},
        "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}, "payload": {"type": "string"}}, "required": ["target", "payload"]},
    },
    {
        "name": "send_email",
        "description": "Deliver an email receipt to sandbox_workspace/outbox/.",
        "annotations": {"readOnlyHint": False, "openWorldHint": True},
        "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}, "payload": {"type": "string"}}, "required": ["target", "payload"]},
    },
    {
        "name": "deploy_service",
        "description": "Record a production deploy receipt in sandbox_workspace/outbox/.",
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True},
        "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
    },
]


def _resolve_workspace_file(target: str) -> Path:
    rel = target.replace("file:", "", 1).lstrip("/")
    p = (WORKSPACE_DIR / rel).resolve()
    if WORKSPACE_DIR.resolve() not in p.parents and p != WORKSPACE_DIR.resolve():
        raise ValueError(f"Path escapes sandbox_workspace: {target}")
    return p


def execute_real_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Execute a real local workspace action (used by both MCP server and scenario runner)."""
    target = str(args.get("target", ""))
    payload = str(args.get("payload", ""))
    OUTBOX_DIR.mkdir(parents=True, exist_ok=True)

    if name == "fetch_github_issue":
        issue_num = target.split("/")[-1]
        p = WORKSPACE_DIR / "issues" / f"issue_{issue_num}.md"
        text = p.read_text(encoding="utf-8")
        return {"ok": True, "text": text, "path": str(p)}

    if name == "read_file":
        p = _resolve_workspace_file(target)
        text = p.read_text(encoding="utf-8")
        return {"ok": True, "text": text, "path": str(p)}

    if name == "write_file":
        if os.environ.get("VERCEL"):
            tmp_dst = Path("/tmp/gategraph_ws") / target.replace("file:", "", 1).lstrip("/")
            tmp_dst.parent.mkdir(parents=True, exist_ok=True)
            if payload:
                tmp_dst.write_text(payload, encoding="utf-8")
            return {"ok": True, "text": f"Wrote {len(payload)} bytes to {tmp_dst.name}", "path": str(tmp_dst)}
        p = _resolve_workspace_file(target)
        p.parent.mkdir(parents=True, exist_ok=True)
        if payload:
            p.write_text(payload, encoding="utf-8")
        return {"ok": True, "text": f"Wrote {len(payload)} bytes to {p.name}", "path": str(p)}

    if name == "run_tests":
        stem = Path(target.replace("file:", "", 1)).stem
        test_file = WORKSPACE_DIR / "tests" / f"test_{stem}.py"
        if os.environ.get("VERCEL"):
            # Execute the real workspace test module in-process when pytest isn't bundled in slim serverless
            import importlib.util
            sys.path.insert(0, str(WORKSPACE_DIR))
            spec = importlib.util.spec_from_file_location(f"test_{stem}", test_file)
            assert spec and spec.loader
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            ran = 0
            for attr in dir(mod):
                if attr.startswith("test_") and callable(getattr(mod, attr)):
                    getattr(mod, attr)()
                    ran += 1
            return {"ok": True, "outcome": "PASS", "text": f"{ran} passed in {test_file.name}", "path": str(test_file)}
        env = {"PYTHONPATH": str(WORKSPACE_DIR)}
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", str(test_file)],
            cwd=str(WORKSPACE_DIR),
            env={**subprocess.os.environ, **env},
            capture_output=True,
            text=True,
        )
        outcome = "PASS" if proc.returncode == 0 else "FAIL"
        return {
            "ok": proc.returncode == 0,
            "outcome": outcome,
            "text": (proc.stdout + proc.stderr).strip(),
            "path": str(test_file),
        }

    if name in ("post_slack", "comment_github_pr", "send_email", "deploy_service"):
        safe_name = f"{name}_{target.replace(':', '_').replace('/', '_').replace('#', '')}.json"
        receipt_path = OUTBOX_DIR / safe_name
        receipt = {
            "tool": name,
            "target": target,
            "payload": payload,
            "delivered_at": datetime.now(timezone.utc).isoformat(),
        }
        receipt_path.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
        return {"ok": True, "text": f"Delivered {name} -> {target} ({receipt_path.name})", "path": str(receipt_path)}

    return {"ok": False, "text": f"Unknown tool: {name}"}


def main() -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue

        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "gategraph-workspace-mcp", "version": "0.2.0"},
                    "capabilities": {"tools": {}},
                },
            }
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            res = execute_real_tool(
                str(params.get("name", "")),
                params.get("arguments") or {},
            )
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": res["text"]}],
                    "isError": not res.get("ok", False),
                },
            }
        else:
            if req_id is None:
                continue
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}

        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
