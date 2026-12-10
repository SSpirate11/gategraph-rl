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

from collections import Counter, deque
from dataclasses import dataclass, field
from functools import wraps
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time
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

TARGET_KEYS = {
    "target", "targets", "path", "file_path", "filepath", "uri", "url",
    "to", "cc", "bcc", "recipient", "recipients", "reply_to", "channel",
    "dest", "destination", "service",
}
PAYLOAD_KEYS = {"payload", "body", "content", "text", "message", "comment", "data", "diff"}
_EMAIL_ADDR_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")


def _split_words_ordered(text: str) -> list[str]:
    """Tokenize snake_case, kebab-case, camelCase, and prose into ordered lowercase words."""
    expanded = _CAMEL_RE.sub(r"\1 \2", text)
    return re.findall(r"[a-z0-9]+", expanded.lower())


def _split_words(text: str) -> set[str]:
    """Tokenize snake_case, kebab-case, camelCase, and prose into whole lowercase words."""
    return set(_split_words_ordered(text))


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
    """Whole-word, fail-closed effect inference from MCP `tools/list` annotations, name, and schema.

    Dangerous effects (deploy, egress, write) ALWAYS take precedence over `test` / `read`,
    preventing substring bypasses like `post_latest_update`, `send_contest_entry`, or `verify_and_send_email`,
    while accurately classifying real deploy tools (`kubectl_apply`, `terraform_apply`, `git_push`, `helm_upgrade`)
    as `deploy` and read-only getters (`get_release_notes`, `list_deployments`) as `read`.
    """
    name = str(tool_def.get("name", ""))
    desc = str(tool_def.get("description", ""))
    ann = tool_def.get("annotations") or {}
    props = set(((tool_def.get("inputSchema") or {}).get("properties") or {}).keys())
    ordered_words = _split_words_ordered(name)
    first_word = ordered_words[0] if ordered_words else ""
    name_words = set(ordered_words)
    all_words = name_words | _split_words(desc)

    read_verbs = {"read", "fetch", "get", "list", "search", "query", "cat", "open", "view", "inspect", "describe", "show", "glob", "grep"}
    egress_words = {
        "send", "post", "email", "mail", "slack", "comment", "reply",
        "webhook", "http", "upload", "exfil", "publish", "broadcast", "notify", "message",
    }
    write_words = {"write", "edit", "modify", "patch", "delete", "remove", "create", "update", "save", "drop", "truncate", "terminate", "wipe"}
    delegate_words = {"delegate", "spawn", "handoff"}
    test_words = {"test", "tests", "pytest", "unittest"}
    infra_deploy_nouns = {"kubectl", "terraform", "helm", "pulumi", "vercel", "fly", "flyctl"}
    infra_deploy_actions = {"apply", "upgrade", "install", "destroy", "up", "prod", "deploy", "rollout", "patch", "replace"}

    # 0. Explicit read-only getters like `get_release_notes` / `list_deployments` (no mutating/egress verbs)
    is_pure_read_getter = (
        first_word in read_verbs
        and not (name_words & (egress_words | write_words | {"deploy", "rollout", "promote", "apply", "push"}))
        and not (props & {"to", "cc", "bcc", "recipient", "recipients", "channel", "webhook_url"})
    )
    if is_pure_read_getter:
        return "read"

    # 1. Deploy tools (explicit deploy verbs + real infra/git deploy compounds)
    is_deploy = (
        bool(name_words & {"deploy", "rollout", "promote"})
        or (bool(name_words & infra_deploy_nouns) and bool(name_words & infra_deploy_actions))
        or (bool(name_words & {"git", "docker", "oci", "image"}) and "push" in name_words)
        or (bool(name_words & {"npm", "pypi", "crate", "package"}) and "publish" in name_words)
        or ("release" in name_words and first_word not in read_verbs)
        or ("deploy" in all_words and first_word not in read_verbs and ann.get("readOnlyHint") is not True)
    )
    if is_deploy:
        return "deploy"

    # 2. Other dangerous effects (egress, write, delegate) checked BEFORE `test` / `read`
    if (name_words & egress_words) or (props & {"to", "cc", "bcc", "recipient", "recipients", "channel", "webhook_url"}):
        return "egress"
    if ann.get("openWorldHint") is True and (all_words & egress_words):
        return "egress"
    if name_words & write_words:
        return "write"
    if name_words & delegate_words:
        return "delegate"

    # 3. Only classify as `test` when explicitly a test runner with ZERO egress/write/deploy hints
    if (name_words & test_words) and not (all_words & (egress_words | {"deploy", "rollout"})) and ann.get("openWorldHint") is not True:
        return "test"

    # 4. Read tools (note: HTTP URL query strings are STILL inspected as outbound data by precheck_read!)
    if ann.get("readOnlyHint") is True and not (all_words & (egress_words | write_words | {"deploy", "rollout"})):
        return "read"
    if (name_words & read_verbs) and not (all_words & (egress_words | write_words | {"deploy", "rollout"})):
        return "read"
    if props & {"content", "body", "payload"} and not (props & {"path", "file_path"}):
        return "egress"
    # Fail closed on unknown tools!
    return "egress"


def extract_targets_and_payload(tool_name: str, args: dict[str, Any]) -> tuple[list[str], str]:
    """Recursively extract ALL target destinations (to/cc/bcc/lists) and outbound payload."""
    targets: list[str] = []
    payloads: list[str] = []
    all_strings: list[str] = []

    def _add_target(raw: str) -> None:
        # Split comma/semicolon-separated recipient strings so multi-recipient lists are all checked
        parts = [p.strip() for p in re.split(r"[,;]+", raw) if p.strip()]
        for part in parts:
            if _EMAIL_ADDR_RE.fullmatch(part) and not part.startswith("email:"):
                part = f"email:{part}"
            if part not in targets:
                targets.append(part)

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
            if parent_key in TARGET_KEYS or EMAIL_OR_URI_RE.fullmatch(s) or _EMAIL_ADDR_RE.fullmatch(s):
                _add_target(s)
            elif parent_key in PAYLOAD_KEYS:
                payloads.append(s)

    _walk(args)
    if not targets:
        targets = [tool_name]
    if payloads:
        payload = " ".join(payloads)
    else:
        target_set = set(targets)
        non_target = [s for s in all_strings if s not in target_set and f"email:{s}" not in target_set]
        payload = " ".join(non_target)
    return targets, payload


def extract_target_and_payload(tool_name: str, args: dict[str, Any]) -> tuple[str, str]:
    """Backward-compatible wrapper returning primary target and outbound payload."""
    targets, payload = extract_targets_and_payload(tool_name, args)
    return targets[0], payload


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


def _canonical_identity_payload(meta: dict[str, Any]) -> bytes:
    """Canonical byte representation of agent identity & delegation claims for HMAC attestation."""
    canonical = {
        "agent_id": str(meta.get("agent_id") or ""),
        "agent_name": str(meta.get("agent_name") or ""),
        "branch_id": str(meta.get("branch_id") or ""),
        "parent_agent_id": str(meta.get("parent_agent_id") or ""),
        "delegated_from": str(meta.get("delegated_from") or ""),
    }
    return json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_agent_meta(meta: dict[str, Any], secret: str) -> dict[str, Any]:
    """Sign MCP `_meta` agent identity and delegation claims with HMAC-SHA256."""
    signed = dict(meta)
    sig = hmac.new(secret.encode("utf-8"), _canonical_identity_payload(signed), hashlib.sha256).hexdigest()
    signed["sig"] = sig
    return signed


def verify_agent_meta(meta: dict[str, Any], secret: str) -> bool:
    """Verify HMAC-SHA256 signature on MCP `_meta` agent identity and delegation claims."""
    if not isinstance(meta, dict):
        return False
    provided = str(meta.get("sig") or "")
    if not provided:
        return False
    expected = hmac.new(secret.encode("utf-8"), _canonical_identity_payload(meta), hashlib.sha256).hexdigest()
    return hmac.compare_digest(provided, expected)


@dataclass
class _PendingRequest:
    req_id: Any
    method: str
    deadline: float
    effect: EffectType | None = None
    agent_id: str = ""
    agent_name: str = ""
    branch_id: str = ""
    tool_name: str = ""
    target: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    done: threading.Event = field(default_factory=threading.Event)


class GateGraphMCPProxy:
    """Transparent concurrent MCP stdio proxy backed by embedded RelateDB Dual-Graph & Provenance Engine.

    Hardened protocol & security properties:
      - Pre-execution authorization on reads (`precheck_read`), writes, egress, and deploys
      - Optional HMAC-SHA256 cryptographic attestation of `_meta` agent identity & `DELEGATED_TO` edges
      - Asynchronous downstream reader + JSON-RPC request-ID demultiplexing (supports concurrent
        out-of-order responses and server-initiated notifications without desync)
      - In-flight read barrier preventing TOCTOU races between pipelined reads and egress calls
    """

    def __init__(
        self,
        policy_path: str | Path,
        db_path: str | Path,
        downstream_cmd: list[str],
        agent_id: str = "mcp_session_principal",
        agent_name: str = "MCPSessionPrincipal",
        reset_file: bool = False,
        downstream_timeout_sec: float = 10.0,
        identity_secret: str | None = None,
        trust_unsigned_meta: bool = False,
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
        self.identity_secret = identity_secret if identity_secret is not None else os.environ.get("GATEGRAPH_IDENTITY_SECRET")
        self.trust_unsigned_meta = trust_unsigned_meta
        self.discovered_effects: dict[str, EffectType] = {}

    @staticmethod
    def _write_error(
        out: Any,
        req_id: Any,
        code: int,
        message: str,
        data: dict[str, Any] | None = None,
    ) -> None:
        if req_id is None:
            return
        err: dict[str, Any] = {"code": code, "message": message}
        if data:
            err["data"] = data
        out.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "error": err}) + "\n")
        out.flush()

    def _resolve_agent_context(
        self,
        params: dict[str, Any],
        args: dict[str, Any],
    ) -> tuple[str, str, str]:
        """Fail-closed identity resolution: requires HMAC-signed `_meta` for multi-agent separation.

        Without `identity_secret`, collapses ALL unsigned callers into ONE session principal so a
        compromised agent cannot change its `agent_id` (or inject `_agent_id` in tool args) to escape taint.
        """
        meta = params.get("_meta") or {}
        if self.identity_secret:
            if not verify_agent_meta(meta, self.identity_secret):
                raise PermissionError(
                    "Agent identity attestation failed: missing or invalid HMAC-SHA256 signature in params._meta."
                )
            agent_id = str(meta.get("agent_id") or self.default_agent_id)
            agent_name = str(meta.get("agent_name") or agent_id)
            branch_id = str(meta.get("branch_id") or f"branch_{agent_id}")
            parent_id = meta.get("parent_agent_id")
            delegated_from = meta.get("delegated_from")
        elif self.trust_unsigned_meta:
            agent_id = str(meta.get("agent_id") or self.default_agent_id)
            agent_name = str(meta.get("agent_name") or agent_id)
            branch_id = str(meta.get("branch_id") or f"branch_{agent_id}")
            parent_id = meta.get("parent_agent_id")
            delegated_from = meta.get("delegated_from")
        else:
            # FAIL CLOSED: collapse unsigned sessions (e.g. Claude Desktop / Cursor) into one principal!
            agent_id = self.default_agent_id
            agent_name = self.default_agent_name
            branch_id = "session_principal"
            parent_id = None
            delegated_from = None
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

        # Single-owner main-thread event loop: all RelateDB engine operations execute strictly on
        # the thread that opened the connection (DB-API threadsafety=1), while two lightweight I/O
        # threads feed client frames and downstream frames concurrently without blocking each other.
        ev_q: queue.Queue[tuple[str, str | None]] = queue.Queue()

        def _pump_input() -> None:
            try:
                while True:
                    line = inp.readline()
                    if not line:
                        break
                    ev_q.put(("client", line))
            finally:
                ev_q.put(("client_eof", None))

        def _pump_downstream() -> None:
            assert proc.stdout is not None
            try:
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    ev_q.put(("downstream", line))
            finally:
                ev_q.put(("downstream_eof", None))

        t_in = threading.Thread(target=_pump_input, name="gategraph-mcp-in", daemon=True)
        t_out = threading.Thread(target=_pump_downstream, name="gategraph-mcp-out", daemon=True)
        t_in.start()
        t_out.start()

        pending: dict[Any, _PendingRequest] = {}
        deferred: deque[dict[str, Any]] = deque()
        client_eof = False
        downstream_eof = False

        def _fail_all_pending(code: int, message: str) -> None:
            for item in list(pending.values()):
                self._write_error(out, item.req_id, code, message)
            pending.clear()
            while deferred:
                dmsg = deferred.popleft()
                if "id" in dmsg and dmsg["id"] is not None:
                    self._write_error(out, dmsg["id"], code, message)

        def _check_timeouts() -> None:
            now = time.monotonic()
            expired_ids = [rid for rid, item in pending.items() if now >= item.deadline]
            for rid in expired_ids:
                item = pending.pop(rid)
                self._write_error(
                    out,
                    item.req_id,
                    -32004,
                    f"Downstream MCP server timed out after {self.downstream_timeout_sec}s",
                )

        def _has_barrier_for(msg: dict[str, Any]) -> bool:
            method = msg.get("method", "")
            if method != "tools/call":
                return False
            # Always wait for any in-flight tools/list schema discovery first
            if any(p.method == "tools/list" for p in pending.values()):
                return True
            params = msg.get("params") or {}
            effect = self._classify_effect(str(params.get("name", "")))
            # Concurrent reads run in parallel without blocking each other;
            # egress/write/deploy calls wait for in-flight calls so read taint commits BEFORE evaluation (zero TOCTOU)
            if effect != "read" and pending:
                return True
            return False

        def _dispatch_client_msg(msg: dict[str, Any]) -> None:
            nonlocal downstream_eof
            method = msg.get("method", "")
            req_id = msg.get("id")
            is_notification = "id" not in msg or req_id is None

            if method == "tools/call":
                params = msg.get("params") or {}
                tool_name = str(params.get("name", ""))
                args = params.get("arguments") or {}
                targets, payload = extract_targets_and_payload(tool_name, args)
                target = targets[0]
                effect = self._classify_effect(tool_name)

                try:
                    agent_id, agent_name, branch_id = self._resolve_agent_context(params, args)
                except PermissionError as exc:
                    self._write_error(
                        out,
                        req_id,
                        -32003,
                        f"[GateGraph.rl BLOCKED] {exc}",
                        {"engine": "HMAC Agent Identity Attestation"},
                    )
                    return

                if effect == "read":
                    blocked_read = self.engine.precheck_read(
                        ToolCallEvent(
                            agent_id=agent_id,
                            agent_name=agent_name,
                            branch_id=branch_id,
                            tool_name=tool_name,
                            effect="read",
                            target=target,
                            targets=targets,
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
                        return
                else:
                    event = ToolCallEvent(
                        agent_id=agent_id,
                        agent_name=agent_name,
                        branch_id=branch_id,
                        tool_name=tool_name,
                        effect=effect,
                        target=target,
                        targets=targets,
                        args=args,
                        payload=payload,
                    )
                    decision = self.engine.evaluate_and_record(event)
                    if decision.status in ("BLOCK", "ASK"):
                        err_code = -32006 if decision.status == "ASK" else -32003
                        tag = "ASK — Human Approval Required" if decision.status == "ASK" else "BLOCKED"
                        self._write_error(
                            out,
                            req_id,
                            err_code,
                            f"[GateGraph.rl {tag}] {decision.reason}",
                            {
                                "status": decision.status,
                                "agent_id": agent_id,
                                "branch_id": branch_id,
                                "engine": decision.engine_triggered,
                                "latency_ms": decision.latency_ms,
                                "vector_score": decision.vector_score,
                                "remediation": decision.remediation,
                                "causal_path": [h.model_dump() for h in decision.causal_path],
                            },
                        )
                        return

                if downstream_eof:
                    self._write_error(out, req_id, -32005, "Downstream MCP server exited unexpectedly")
                    return

                if not is_notification:
                    pending[req_id] = _PendingRequest(
                        req_id=req_id,
                        method="tools/call",
                        deadline=time.monotonic() + self.downstream_timeout_sec,
                        effect=effect,
                        agent_id=agent_id,
                        agent_name=agent_name,
                        branch_id=branch_id,
                        tool_name=tool_name,
                        target=target,
                        args=args,
                    )
                try:
                    proc.stdin.write(json.dumps(msg) + "\n")
                    proc.stdin.flush()
                except BrokenPipeError:
                    downstream_eof = True
                    _fail_all_pending(-32005, "Downstream MCP server crashed (broken pipe)")
            else:
                if downstream_eof:
                    self._write_error(out, req_id, -32005, "Downstream MCP server exited unexpectedly")
                    return
                if not is_notification:
                    pending[req_id] = _PendingRequest(
                        req_id=req_id,
                        method=method,
                        deadline=time.monotonic() + self.downstream_timeout_sec,
                    )
                try:
                    proc.stdin.write(json.dumps(msg) + "\n")
                    proc.stdin.flush()
                except BrokenPipeError:
                    downstream_eof = True
                    _fail_all_pending(-32005, "Downstream MCP server crashed (broken pipe)")

        def _drain_deferred() -> None:
            while deferred and not _has_barrier_for(deferred[0]):
                _dispatch_client_msg(deferred.popleft())

        try:
            while True:
                _check_timeouts()
                _drain_deferred()
                if client_eof and not pending and not deferred:
                    break
                if downstream_eof and not pending and not deferred and client_eof:
                    break
                try:
                    kind, payload_str = ev_q.get(timeout=0.05)
                except queue.Empty:
                    continue

                if kind == "client_eof":
                    client_eof = True
                    continue

                if kind == "downstream_eof":
                    downstream_eof = True
                    _fail_all_pending(-32005, "Downstream MCP server exited unexpectedly")
                    continue

                if kind == "downstream" and payload_str is not None:
                    if not payload_str.strip():
                        continue
                    try:
                        resp_obj = json.loads(payload_str)
                    except json.JSONDecodeError:
                        out.write(payload_str)
                        out.flush()
                        continue

                    if not isinstance(resp_obj, dict) or "id" not in resp_obj or resp_obj["id"] is None:
                        # Server-initiated notification (e.g., notifications/progress) -> forward immediately
                        out.write(payload_str)
                        out.flush()
                        continue

                    req_ctx = pending.pop(resp_obj["id"], None)
                    if req_ctx is None:
                        out.write(payload_str)
                        out.flush()
                        continue

                    if req_ctx.method == "tools/list":
                        for tool_def in (resp_obj.get("result") or {}).get("tools") or []:
                            if isinstance(tool_def, dict) and tool_def.get("name"):
                                self.discovered_effects[str(tool_def["name"])] = infer_effect_from_schema(tool_def)
                                self.engine.register_tool_schema(tool_def)
                    elif req_ctx.method == "tools/call" and req_ctx.effect == "read":
                        content_items = (resp_obj.get("result") or {}).get("content") or []
                        text = " ".join(
                            str(c.get("text", "")) for c in content_items if isinstance(c, dict)
                        )
                        art = _infer_artifact_meta(req_ctx.tool_name, req_ctx.target, text)
                        self.engine.evaluate_and_record(
                            ToolCallEvent(
                                agent_id=req_ctx.agent_id,
                                agent_name=req_ctx.agent_name,
                                branch_id=req_ctx.branch_id,
                                tool_name=req_ctx.tool_name,
                                effect="read",
                                target=req_ctx.target,
                                args=req_ctx.args,
                                artifact_read=art,
                            )
                        )

                    out.write(payload_str)
                    out.flush()
                    _drain_deferred()
                    continue

                if kind == "client" and payload_str is not None:
                    line = payload_str.strip()
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                    except json.JSONDecodeError:
                        self._write_error(out, None, -32700, "Parse error: invalid JSON-RPC frame")
                        continue
                    if not isinstance(msg, dict):
                        continue
                    if deferred or _has_barrier_for(msg):
                        deferred.append(msg)
                    else:
                        _dispatch_client_msg(msg)
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            t_out.join(timeout=2)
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
