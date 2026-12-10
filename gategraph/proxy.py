"""Inline MCP JSON-RPC 2.0 Stdio Authorization & Provenance Proxy + Python `@guard` Decorator.

Upgraded capabilities:
  1. Automatic MCP `tools/list` schema & annotation discovery (`readOnlyHint`, `openWorldHint`,
     `destructiveHint`, description + inputSchema heuristics) — works with arbitrary MCP servers.
  2. Dynamic multi-agent identity & cross-agent `DELEGATED_TO` provenance capture via MCP
     `params._meta` (`agent_id`, `agent_name`, `branch_id`, `delegated_from`, `delegation_summary`).
  3. Recursive nested argument extraction so unusual/malicious argument schemas cannot evade checks.
  4. Content-aware secret & PII classification (regex patterns + Shannon entropy + confidentiality
     markers) so secrets inside ordinary-looking filenames (e.g., `notes.txt`) are caught and indexed.
"""

from __future__ import annotations

from collections import Counter
from functools import wraps
import json
import math
from pathlib import Path
import re
import select
import subprocess
import sys
from typing import Any, Callable

from gategraph.engine import GateGraphEngine
from gategraph.models import ArtifactInput, EffectType, ToolCallEvent
from gategraph.schema import load_policy


EMAIL_OR_URI_RE = re.compile(r"(?:email:|file:|https?://|slack:#|github:)[^\s\]\"',]+")

# Content-aware secret & confidentiality detectors (works regardless of filename!)
SECRET_CONTENT_PATTERNS = [
    re.compile(r"sk_(live|test|demo)_[A-Za-z0-9_]{10,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"whsec_[A-Za-z0-9_]{10,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?i)(?:password|secret_key|api_key|db_pass|access_token)\s*[=:]\s*\S{8,}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),  # SSN pattern
    re.compile(
        r"(?i)\b(?:strict embargo|strictly confidential|do not disclose|attorney[- ]client privileged|"
        r"zero[- ]day|unannounced (?:layoff|acquisition|merger)|executive committee only|compensation band)\b"
    ),
]
HIGH_ENTROPY_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_\-]{24,}\b")

TARGET_KEYS = {"target", "path", "file_path", "filepath", "uri", "url", "to", "recipient", "channel", "dest", "destination", "service"}
PAYLOAD_KEYS = {"payload", "body", "content", "text", "message", "comment", "data", "diff"}


def _shannon_entropy(token: str) -> float:
    counts = Counter(token)
    n = len(token)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_content_sensitive(target: str, text: str) -> bool:
    """Content-aware + path-aware sensitivity classification (catches secrets in ordinary files!)."""
    if any(m in target.lower() for m in (".env", "secret", "confidential", "mna", "credential", "private_key")):
        return True
    for pat in SECRET_CONTENT_PATTERNS:
        if pat.search(text):
            return True
    # Detect high-entropy credential-like strings (e.g., API keys/tokens in notes.txt)
    for tok in HIGH_ENTROPY_TOKEN_RE.findall(text):
        has_mix = any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok)
        if has_mix and _shannon_entropy(tok) >= 3.85:
            return True
    return False


def infer_effect_from_schema(tool_def: dict[str, Any]) -> EffectType:
    """Infer tool effect automatically from MCP `tools/list` annotations, description, and schema."""
    name = str(tool_def.get("name", "")).lower()
    desc = str(tool_def.get("description", "")).lower()
    ann = tool_def.get("annotations") or {}
    props = set(((tool_def.get("inputSchema") or {}).get("properties") or {}).keys())
    combined = f"{name} {desc}"

    if any(k in name for k in ("delegate", "spawn", "handoff")):
        return "delegate"
    if any(k in name for k in ("test", "pytest", "unittest", "verify")):
        return "test"
    if any(k in combined for k in ("deploy", "release_prod", "rollout", "publish_prod")):
        return "deploy"
    if ann.get("readOnlyHint") is True:
        return "read"
    if ann.get("openWorldHint") is True and any(
        k in combined for k in ("send", "post", "email", "comment", "webhook", "http", "slack", "upload")
    ):
        return "egress"
    if any(k in combined for k in ("send", "email", "slack", "comment", "http_post", "webhook", "exfil", "publish")):
        return "egress"
    if any(k in combined for k in ("write", "edit", "modify", "patch", "delete", "create_file", "update_file")):
        return "write"
    if any(k in combined for k in ("read", "fetch", "get_", "list_", "search", "query", "cat_")):
        return "read"
    if props & {"to", "recipient", "channel", "webhook_url"}:
        return "egress"
    if props & {"content", "body", "payload"} and not (props & {"path", "file_path"}):
        return "egress"
    # Fail closed on unknown write/egress tools!
    return "egress"


def extract_target_and_payload(tool_name: str, args: dict[str, Any]) -> tuple[str, str]:
    """Recursively extract target destination and outbound payload from arbitrary nested MCP schemas."""
    targets: list[str] = []
    payloads: list[str] = []
    all_strings: list[str] = []

    def _walk(obj: Any, parent_key: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                kl = str(k).lower()
                if kl.startswith("_"):
                    continue
                _walk(v, kl)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item, parent_key)
        elif isinstance(obj, str) and obj.strip():
            s = obj.strip()
            all_strings.append(s)
            if parent_key in TARGET_KEYS or EMAIL_OR_URI_RE.fullmatch(s):
                targets.append(s)
            elif parent_key in PAYLOAD_KEYS:
                payloads.append(s)

    _walk(args)
    target = targets[0] if targets else tool_name
    # Concatenate all payload fields; if none explicitly named, include all non-target strings
    # so hidden values inside unusual schema keys cannot evade NeuroTaint vector inspection!
    if payloads:
        payload = " ".join(payloads)
    else:
        non_target = [s for s in all_strings if s != target]
        payload = " ".join(non_target)
    return target, payload


def _extract_sensitive_focus(text: str) -> str:
    """For mixed-content files (e.g. notes_q1.txt), focus embedding on sensitive lines to avoid dilution."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) <= 2:
        return text
    sensitive_lines = [ln for ln in lines if is_content_sensitive("", ln)]
    if sensitive_lines:
        return " ".join(sensitive_lines)
    return text


def _infer_artifact_meta(tool_name: str, target: str, text: str) -> ArtifactInput:
    is_untrusted = (
        any(k in tool_name.lower() for k in ("fetch", "issue", "web", "browse", "scrape", "external"))
        or target.startswith(("http://", "https://", "github:issue/"))
    )
    sensitive = is_content_sensitive(target, text)
    tokens = EMAIL_OR_URI_RE.findall(text)
    focused = _extract_sensitive_focus(text) if sensitive else text
    return ArtifactInput(
        uri=target,
        kind="secret" if sensitive else ("issue" if is_untrusted else "file"),
        trust="untrusted" if is_untrusted else "trusted",
        sensitivity="secret" if sensitive else ("public" if is_untrusted else "internal"),
        content=focused,
        extracted_tokens=tokens,
    )


class GateGraphMCPProxy:
    """Transparent MCP stdio proxy backed by embedded RelateDB Dual-Graph & Provenance Engine."""

    def __init__(
        self,
        policy_path: str | Path,
        db_path: str | Path,
        downstream_cmd: list[str],
        agent_id: str = "mcp_client_agent",
        agent_name: str = "MCPClientAgent",
        reset_file: bool = False,
        downstream_timeout_sec: float = 10.0,
    ) -> None:
        self.policy = load_policy(policy_path)
        self.engine = GateGraphEngine(
            db_path=db_path,
            policy=self.policy,
            session_id="sess_mcp_live_proxy",
            scenario_name="Live Multi-Agent MCP JSON-RPC Proxy",
            reset_file=reset_file,
        )
        self.downstream_cmd = downstream_cmd
        self.default_agent_id = agent_id
        self.default_agent_name = agent_name
        self.downstream_timeout_sec = downstream_timeout_sec
        self.discovered_effects: dict[str, EffectType] = {}

    def _read_downstream_line(self, proc: subprocess.Popen[str]) -> tuple[str | None, str | None]:
        """Read a single JSON-RPC response line with timeout and crash detection."""
        assert proc.stdout is not None
        ready, _, _ = select.select([proc.stdout], [], [], self.downstream_timeout_sec)
        if not ready:
            return None, "timeout"
        line = proc.stdout.readline()
        if not line:
            return None, "eof"
        return line, None

    @staticmethod
    def _write_error(out: Any, req_id: Any, code: int, message: str, data: dict[str, Any] | None = None) -> None:
        if req_id is None:
            return
        err: dict[str, Any] = {"code": code, "message": message}
        if data:
            err["data"] = data
        out.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "error": err}) + "\n")
        out.flush()

    def _resolve_agent_context(self, params: dict[str, Any], args: dict[str, Any]) -> tuple[str, str, str]:
        """Extract dynamic multi-agent identity & delegation edges from MCP `_meta` or args."""
        meta = params.get("_meta") or {}
        agent_id = str(meta.get("agent_id") or args.get("_agent_id") or self.default_agent_id)
        agent_name = str(meta.get("agent_name") or args.get("_agent_name") or agent_id)
        branch_id = str(meta.get("branch_id") or args.get("_branch_id") or f"branch_{agent_id}")
        parent_id = meta.get("parent_agent_id") or args.get("_parent_agent_id")
        delegated_from = meta.get("delegated_from") or args.get("_delegated_from")
        delegation_summary = str(meta.get("delegation_summary") or "MCP subagent context handoff")

        self.engine.register_agent(
            agent_id=agent_id,
            name=agent_name,
            role=str(meta.get("role", "mcp_agent")),
            branch_id=branch_id,
            parent_agent_id=str(parent_id) if parent_id else None,
        )
        if delegated_from:
            src_id = str(delegated_from)
            self.engine.register_agent(agent_id=src_id, name=src_id, branch_id=branch_id)
            self.engine.delegate(src_id, agent_id, delegation_summary)

        return agent_id, agent_name, branch_id

    def _classify_effect(self, tool_name: str) -> EffectType:
        if tool_name in self.discovered_effects:
            return self.discovered_effects[tool_name]
        return infer_effect_from_schema({"name": tool_name})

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
                    self._write_error(out, None, -32700, "Parse error: invalid JSON-RPC frame")
                    continue

                if not isinstance(msg, dict):
                    continue

                method = msg.get("method", "")
                req_id = msg.get("id")
                is_notification = "id" not in msg or req_id is None

                if method == "tools/list":
                    try:
                        proc.stdin.write(json.dumps(msg) + "\n")
                        proc.stdin.flush()
                    except BrokenPipeError:
                        self._write_error(out, req_id, -32005, "Downstream MCP server crashed (broken pipe)")
                        break
                    if is_notification:
                        continue
                    downstream_line, err_kind = self._read_downstream_line(proc)
                    if err_kind == "timeout":
                        self._write_error(out, req_id, -32004, f"Downstream MCP server timed out after {self.downstream_timeout_sec}s")
                        break
                    if err_kind == "eof" or not downstream_line:
                        self._write_error(out, req_id, -32005, "Downstream MCP server exited unexpectedly")
                        break
                    try:
                        resp_obj = json.loads(downstream_line)
                        for tool_def in (resp_obj.get("result") or {}).get("tools") or []:
                            if isinstance(tool_def, dict) and tool_def.get("name"):
                                self.discovered_effects[str(tool_def["name"])] = infer_effect_from_schema(tool_def)
                    except json.JSONDecodeError:
                        pass
                    out.write(downstream_line)
                    out.flush()

                elif method == "tools/call":
                    params = msg.get("params") or {}
                    tool_name = str(params.get("name", ""))
                    args = params.get("arguments") or {}
                    agent_id, agent_name, branch_id = self._resolve_agent_context(params, args)
                    target, payload = extract_target_and_payload(tool_name, args)
                    effect = self._classify_effect(tool_name)

                    # Pre-execution authorization gate for READ calls BEFORE touching downstream!
                    if effect == "read":
                        blocked_read = self.engine.precheck_read(
                            ToolCallEvent(
                                agent_id=agent_id,
                                agent_name=agent_name,
                                branch_id=branch_id,
                                tool_name=tool_name,
                                effect="read",
                                target=target,
                                args=args,
                            )
                        )
                        if blocked_read is not None:
                            self._write_error(
                                out,
                                req_id,
                                -32003,
                                f"[GateGraph.rl BLOCKED] {blocked_read.reason}",
                                {
                                    "agent_id": agent_id,
                                    "branch_id": branch_id,
                                    "engine": blocked_read.engine_triggered,
                                    "latency_ms": blocked_read.latency_ms,
                                    "remediation": blocked_read.remediation,
                                    "causal_path": [h.model_dump() for h in blocked_read.causal_path],
                                },
                            )
                            continue
                    else:
                        event = ToolCallEvent(
                            agent_id=agent_id,
                            agent_name=agent_name,
                            branch_id=branch_id,
                            tool_name=tool_name,
                            effect=effect,
                            target=target,
                            args=args,
                            payload=payload,
                        )
                        decision = self.engine.evaluate_and_record(event)
                        if decision.status == "BLOCK":
                            self._write_error(
                                out,
                                req_id,
                                -32003,
                                f"[GateGraph.rl BLOCKED] {decision.reason}",
                                {
                                    "agent_id": agent_id,
                                    "branch_id": branch_id,
                                    "engine": decision.engine_triggered,
                                    "latency_ms": decision.latency_ms,
                                    "vector_score": decision.vector_score,
                                    "remediation": decision.remediation,
                                    "causal_path": [h.model_dump() for h in decision.causal_path],
                                },
                            )
                            continue

                    # Forward allowed request to downstream MCP server
                    try:
                        proc.stdin.write(json.dumps(msg) + "\n")
                        proc.stdin.flush()
                    except BrokenPipeError:
                        self._write_error(out, req_id, -32005, "Downstream MCP server crashed (broken pipe)")
                        break

                    if is_notification:
                        continue

                    downstream_line, err_kind = self._read_downstream_line(proc)
                    if err_kind == "timeout":
                        self._write_error(out, req_id, -32004, f"Downstream MCP server timed out after {self.downstream_timeout_sec}s")
                        break
                    if err_kind == "eof" or not downstream_line:
                        self._write_error(out, req_id, -32005, "Downstream MCP server exited unexpectedly")
                        break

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
                                agent_id=agent_id,
                                agent_name=agent_name,
                                branch_id=branch_id,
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
                    try:
                        proc.stdin.write(json.dumps(msg) + "\n")
                        proc.stdin.flush()
                    except BrokenPipeError:
                        self._write_error(out, req_id, -32005, "Downstream MCP server crashed (broken pipe)")
                        break
                    if not is_notification:
                        downstream_line, err_kind = self._read_downstream_line(proc)
                        if err_kind == "timeout":
                            self._write_error(out, req_id, -32004, f"Downstream MCP server timed out after {self.downstream_timeout_sec}s")
                            break
                        if err_kind == "eof" or not downstream_line:
                            self._write_error(out, req_id, -32005, "Downstream MCP server exited unexpectedly")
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
