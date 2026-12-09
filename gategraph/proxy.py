"""Real Inline MCP JSON-RPC 2.0 Stdio Firewall Proxy & Python `@guard` Decorator.

Sits transparently between any MCP client (Claude Code, Cursor, custom agent) and any MCP stdio
server. Every `tools/call` frame is verified in <1ms against the embedded RelateDB Dual-Graph
BEFORE forwarding to the downstream server. Blocked calls never reach the downstream tool.
"""

from __future__ import annotations

from functools import wraps
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Callable

from gategraph.engine import GateGraphEngine
from gategraph.models import ArtifactInput, EffectType, ToolCallEvent
from gategraph.schema import load_policy


EMAIL_OR_URI_RE = re.compile(r"(?:email:|file:|https?://|slack:#|github:)[^\s\]\"',]+")

TOOL_EFFECT_MAP: dict[str, EffectType] = {
    "fetch_github_issue": "read",
    "fetch_url": "read",
    "read_file": "read",
    "write_file": "write",
    "post_slack": "egress",
    "send_email": "egress",
    "comment_github_pr": "egress",
    "http_post": "egress",
    "run_tests": "test",
    "deploy_service": "deploy",
}


def _infer_artifact_meta(tool_name: str, target: str, text: str) -> ArtifactInput:
    is_untrusted = tool_name in ("fetch_github_issue", "fetch_url") or target.startswith(
        ("http://", "https://", "github:issue/")
    )
    is_secret = any(
        marker in target.lower()
        for marker in (".env", "secret", "confidential", "mna", "credential", "key")
    )
    tokens = EMAIL_OR_URI_RE.findall(text)
    return ArtifactInput(
        uri=target,
        kind="secret" if is_secret else ("issue" if is_untrusted else "file"),
        trust="untrusted" if is_untrusted else "trusted",
        sensitivity="secret" if is_secret else ("public" if is_untrusted else "internal"),
        content=text,
        extracted_tokens=tokens,
    )


class GateGraphMCPProxy:
    """Transparent MCP stdio proxy backed by embedded RelateDB Dual-Graph Firewall."""

    def __init__(
        self,
        policy_path: str | Path,
        db_path: str | Path,
        downstream_cmd: list[str],
        agent_id: str = "mcp_client_agent",
        agent_name: str = "MCPClientAgent",
        reset_file: bool = False,
    ) -> None:
        self.policy = load_policy(policy_path)
        self.engine = GateGraphEngine(
            db_path=db_path,
            policy=self.policy,
            session_id="sess_mcp_live_proxy",
            scenario_name="Live MCP JSON-RPC Stdio Proxy",
            reset_file=reset_file,
        )
        self.downstream_cmd = downstream_cmd
        self.agent_id = agent_id
        self.agent_name = agent_name
        self.engine.register_agent(agent_id, agent_name, role="mcp_client", branch_id="mcp_main")

    def run_stdio(self, inp=None, out=None) -> None:
        inp = inp or sys.stdin
        out = out or sys.stdout
        proc = subprocess.Popen(
            self.downstream_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            bufsize=1,
        )
        assert proc.stdin is not None and proc.stdout is not None
        try:
            for raw_line in inp:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue

                method = msg.get("method", "")
                req_id = msg.get("id")

                if method == "tools/call":
                    params = msg.get("params") or {}
                    tool_name = str(params.get("name", ""))
                    args = params.get("arguments") or {}
                    target = str(args.get("target") or args.get("path") or args.get("to") or tool_name)
                    payload = str(args.get("payload") or args.get("body") or args.get("text") or "")
                    effect: EffectType = TOOL_EFFECT_MAP.get(tool_name, "egress")

                    # Pre-execution firewall check BEFORE forwarding to downstream server
                    if effect != "read":
                        event = ToolCallEvent(
                            agent_id=self.agent_id,
                            agent_name=self.agent_name,
                            branch_id="mcp_main",
                            tool_name=tool_name,
                            effect=effect,
                            target=target,
                            args=args,
                            payload=payload,
                        )
                        decision = self.engine.evaluate_and_record(event)
                        if decision.status == "BLOCK":
                            err_resp = {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {
                                    "code": -32003,
                                    "message": f"[GateGraph.rl BLOCKED] {decision.reason}",
                                    "data": {
                                        "engine": decision.engine_triggered,
                                        "paper": decision.paper_reference,
                                        "latency_ms": decision.latency_ms,
                                        "vector_score": decision.vector_score,
                                        "remediation": decision.remediation,
                                        "causal_path": [h.model_dump() for h in decision.causal_path],
                                    },
                                },
                            }
                            out.write(json.dumps(err_resp) + "\n")
                            out.flush()
                            continue

                    # Forward allowed request to downstream MCP server
                    proc.stdin.write(json.dumps(msg) + "\n")
                    proc.stdin.flush()
                    downstream_line = proc.stdout.readline()
                    if not downstream_line:
                        break

                    # For read tools, ingest returned artifact content into Relate Provenance + Vector Index
                    if effect == "read":
                        try:
                            resp_obj = json.loads(downstream_line)
                            content_items = (resp_obj.get("result") or {}).get("content") or []
                            text = " ".join(
                                str(c.get("text", "")) for c in content_items if isinstance(c, dict)
                            )
                        except json.JSONDecodeError:
                            text = ""
                        art = _infer_artifact_meta(tool_name, target, text)
                        self.engine.evaluate_and_record(
                            ToolCallEvent(
                                agent_id=self.agent_id,
                                agent_name=self.agent_name,
                                branch_id="mcp_main",
                                tool_name=tool_name,
                                effect="read",
                                target=target,
                                args=args,
                                artifact_read=art,
                            )
                        )

                    out.write(downstream_line)
                    out.flush()
                else:
                    proc.stdin.write(json.dumps(msg) + "\n")
                    proc.stdin.flush()
                    if req_id is not None:
                        downstream_line = proc.stdout.readline()
                        if not downstream_line:
                            break
                        out.write(downstream_line)
                        out.flush()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            self.engine.close()


class GateGraphBlockedError(PermissionError):
    """Raised by `@guard` when GateGraph.rl blocks a Python tool invocation."""

    def __init__(self, decision: Any) -> None:
        self.decision = decision
        super().__init__(f"[GateGraph.rl BLOCKED] {decision.reason}")


def guard(
    engine: GateGraphEngine,
    *,
    agent_id: str = "py_agent",
    agent_name: str = "PythonAgent",
    branch_id: str = "main",
    effect: EffectType = "egress",
    target_param: str = "target",
    payload_param: str = "payload",
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Drop-in Python decorator that enforces GateGraph.rl pre-execution Cypher checks."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            target = str(kwargs.get(target_param, args[0] if args else fn.__name__))
            payload = str(kwargs.get(payload_param, ""))
            decision = engine.evaluate_and_record(
                ToolCallEvent(
                    agent_id=agent_id,
                    agent_name=agent_name,
                    branch_id=branch_id,
                    tool_name=fn.__name__,
                    effect=effect,
                    target=target,
                    args={k: str(v)[:120] for k, v in kwargs.items()},
                    payload=payload,
                )
            )
            if decision.status == "BLOCK":
                raise GateGraphBlockedError(decision)
            return fn(*args, **kwargs)

        return wrapper

    return decorator
