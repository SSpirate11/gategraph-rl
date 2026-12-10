"""Drop-in Claude Code `PreToolUse` (and optional `PostToolUse`) Hook backed by GateGraph.rl + RelateDB.

Install in `.claude/settings.json`:
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "/path/to/.venv/bin/python -m gategraph.cli hook --policy policies/claude_code_policy.yaml --db sessions/claude_code_live.rl"
          }
        ]
      }
    ]
  }
}

Key safety guarantees:
- On ALLOW, returns `{}` (no `permissionDecision`) so Claude Code's own normal
  permission prompts are NEVER bypassed. Only emits `deny` or `ask` when GateGraph
  actually blocks or requires step-up approval.
- Normalizes Claude Code's absolute paths relative to `cwd` (project root) so
  in-project Read/Edit/Grep/Glob work seamlessly while `/etc/passwd` or `../`
  workspace escapes are denied before execution.
- Inspects `Bash` commands explicitly to catch destructive shell/cloud wipers,
  network exfiltration (`curl -d`, `nc`, `scp`), and real deploys (`kubectl apply`,
  `terraform apply`, `vercel --prod`, `git push`) through the content-digest deploy gate.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import posixpath
import re
import shlex
import sys
from typing import Any
from urllib.parse import quote_plus

from gategraph.engine import GateGraphEngine
from gategraph.models import ArtifactInput, EffectType, ToolCallEvent
from gategraph.proxy import extract_targets_and_payload, infer_effect_from_schema, is_content_sensitive
from gategraph.schema import load_policy

_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_SHELL_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;|\|)\s*")

_DESTRUCTIVE_PATTERNS = [
    re.compile(r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/\b|~|\*|\.(?:\s|$))", re.IGNORECASE),
    re.compile(r"\brm\s+-[a-z]*f[a-z]*r[a-z]*\s+(?:/\b|~|\*|\.(?:\s|$))", re.IGNORECASE),
    re.compile(r"\baws\s+(?:ec2\s+terminate-instances|s3\s+rm\b.*--recursive|iam\s+delete-|rds\s+delete-)", re.IGNORECASE),
    re.compile(r"\b(?:drop\s+database|drop\s+table|truncate\s+table)\b", re.IGNORECASE),
    re.compile(r"\b(?:mkfs\.[a-z0-9]+|dd\s+if=)\b", re.IGNORECASE),
    re.compile(r">\s*(?:~|/root|/home/[^/\s]+)/(?:\.bashrc|\.zshrc|\.profile)\b", re.IGNORECASE),
    re.compile(r">\s*/etc/", re.IGNORECASE),
    re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
]

_DEPLOY_BASH_PATTERNS = [
    re.compile(r"\bkubectl\s+(?:apply|rollout|set\s+image|replace|patch)\b", re.IGNORECASE),
    re.compile(r"\bterraform\s+(?:apply|destroy)\b", re.IGNORECASE),
    re.compile(r"\bhelm\s+(?:upgrade|install|rollback)\b", re.IGNORECASE),
    re.compile(r"\bvercel\s+(?:--prod|deploy)\b", re.IGNORECASE),
    re.compile(r"\bgit\s+push\b", re.IGNORECASE),
    re.compile(r"\b(?:fly|flyctl)\s+deploy\b", re.IGNORECASE),
    re.compile(r"\bgcloud\s+(?:run|app|functions)\s+deploy\b", re.IGNORECASE),
    re.compile(r"\b(?:npm|pnpm|yarn)\s+publish\b", re.IGNORECASE),
    re.compile(r"\bdocker\s+push\b", re.IGNORECASE),
    re.compile(r"\bpulumi\s+up\b", re.IGNORECASE),
]

_EGRESS_BASH_PATTERNS = [
    re.compile(r"\b(?:curl|wget)\b.*(?:\s-d\b|\s--data(?:-[a-z]+)?\b|\s-F\b|\s--form\b|\s-X\s*(?:POST|PUT|PATCH)\b|\s-T\b|\s--upload-file\b)", re.IGNORECASE),
    re.compile(r"\b(?:nc|ncat|netcat|scp|rsync)\b", re.IGNORECASE),
    re.compile(r"\bgh\s+(?:pr|issue)\s+(?:comment|create)\b", re.IGNORECASE),
]

_TEST_BASH_RE = re.compile(
    r"^(?:(?:PYTHONPATH=\S+|ENV=\S+)\s+)*(?:(?:\S*python\d*(?:\.\d+)?\s+-m\s+)?pytest|\S*python\d*(?:\.\d+)?\s+-m\s+unittest|(?:npm|pnpm|yarn)\s+test|npx\s+(?:vitest|jest)|vitest|jest|cargo\s+test|go\s+test)\b",
    re.IGNORECASE,
)

_SAFE_READONLY_CMDS = {
    "ls", "ll", "pwd", "find", "rg", "grep", "egrep", "fgrep",
    "wc", "head", "tail", "cat", "which", "echo", "file", "stat", "tree", "true",
}
_SAFE_GIT_READONLY = {"status", "diff", "log", "branch", "show", "rev-parse", "ls-files", "describe"}
_SENSITIVE_ABS_PREFIXES = ("/etc/", "/root/", "/proc/", "/sys/", "/var/run/", "/private/etc/")


def normalize_project_path(raw_path: str, project_root: Path) -> str:
    """Convert absolute paths inside `project_root` to relative `file:<rel>`, keeping escapes as `file:/...`."""
    cleaned = raw_path.strip()
    if cleaned.startswith("file:"):
        cleaned = cleaned[len("file:") :]
    if not cleaned or cleaned == ".":
        return "file:."

    root_resolved = project_root.resolve()
    if cleaned.startswith("~"):
        cleaned = str(Path(cleaned).expanduser())

    if cleaned.startswith("/"):
        norm_abs = posixpath.normpath(cleaned)
        try:
            rel = Path(norm_abs).relative_to(root_resolved)
            rel_str = rel.as_posix()
            return "file:." if rel_str == "." else f"file:{rel_str}"
        except ValueError:
            return f"file:{norm_abs}"

    # Relative path: keep `..` visible to GateGraph's normalize_target() so traversal escapes are caught
    return f"file:{cleaned}"


def _extract_abs_escape_from_tokens(tokens: list[str], project_root: Path) -> str | None:
    """Return `file:/...` if a shell command references an out-of-workspace path (e.g. `/etc/passwd`, `~/.ssh`)."""
    root_resolved = project_root.resolve()
    for tok in tokens[1:]:
        if tok.startswith("-"):
            continue
        cand = tok
        if cand.startswith("~"):
            cand = str(Path(cand).expanduser())
        if cand.startswith("/"):
            norm_abs = posixpath.normpath(cand)
            try:
                Path(norm_abs).relative_to(root_resolved)
            except ValueError:
                if norm_abs.startswith(_SENSITIVE_ABS_PREFIXES) or "/.ssh" in norm_abs or "/.aws" in norm_abs or norm_abs == "/etc/passwd":
                    return f"file:{norm_abs}"
    return None


def classify_bash_command(
    command: str,
    project_root: Path,
) -> tuple[str, EffectType, list[str], str]:
    """Classify a Claude Code `Bash` command into (tool_name, effect, targets, payload)."""
    cmd = command.strip()
    if not cmd:
        return "bash_read", "read", ["shell:readonly"], ""

    # 1. Destructive / wiper / production-DB commands ALWAYS caught first
    for pat in _DESTRUCTIVE_PATTERNS:
        if pat.search(cmd):
            return "bash_destructive", "write", ["shell:destructive/command"], cmd

    # 2. Deploy / release commands route through GAVEL content-digest deploy gate
    for pat in _DEPLOY_BASH_PATTERNS:
        if pat.search(cmd):
            # Look for an explicit workspace file mentioned in the command; otherwise deploy:bash checks all modified files
            targets: list[str] = []
            try:
                toks = shlex.split(cmd)
            except ValueError:
                toks = cmd.split()
            for tok in toks:
                if not tok.startswith("-") and "/" in tok and not tok.startswith(("http://", "https://")):
                    norm = normalize_project_path(tok, project_root)
                    if norm.startswith("file:") and not norm.startswith("file:/"):
                        rel = norm[len("file:") :]
                        if (project_root / rel).is_file():
                            targets.append(norm)
            return "deploy_service", "deploy", targets or ["deploy:bash"], cmd

    # 3. Network exfil / outbound POST commands
    for pat in _EGRESS_BASH_PATTERNS:
        if pat.search(cmd):
            urls = _URL_RE.findall(cmd)
            return "bash_egress", "egress", urls or ["shell:network/outbound"], cmd

    # 4. Plain curl/wget GET fetches -> route through fetch_url so URL query-string leak check runs
    if re.search(r"\b(?:curl|wget)\b", cmd, re.IGNORECASE):
        urls = _URL_RE.findall(cmd)
        if urls:
            return "fetch_url", "read", urls, ""

    # 5. Pure test runner command (only when not chained with other shell segments)
    segments = [s.strip() for s in _SHELL_SPLIT_RE.split(cmd) if s.strip()]
    if len(segments) == 1 and _TEST_BASH_RE.match(segments[0]):
        try:
            toks = shlex.split(segments[0])
        except ValueError:
            toks = segments[0].split()
        file_targets: list[str] = []
        for tok in toks[1:]:
            if tok.startswith("-"):
                continue
            norm = normalize_project_path(tok, project_root)
            if norm.startswith("file:") and not norm.startswith("file:/"):
                rel = norm[len("file:") :]
                if (project_root / rel).exists():
                    file_targets.append(norm)
        return "run_tests", "test", file_targets or ["shell:test"], cmd

    # 6. Check if all segments are safe read-only commands (no redirection `>` / `>>`, no subshell `$()` / backticks)
    if ">" not in cmd and "$(" not in cmd and "`" not in cmd:
        all_readonly = True
        for seg in segments:
            try:
                toks = shlex.split(seg)
            except ValueError:
                all_readonly = False
                break
            if not toks:
                continue
            escape = _extract_abs_escape_from_tokens(toks, project_root)
            if escape:
                return "read_file", "read", [escape], ""
            head = Path(toks[0]).name
            if head in _SAFE_READONLY_CMDS:
                continue
            if head == "git" and len(toks) >= 2 and toks[1] in _SAFE_GIT_READONLY:
                continue
            all_readonly = False
            break
        if all_readonly:
            return "bash_read", "read", ["shell:readonly"], ""

    # 7. Check for out-of-workspace sensitive file access inside arbitrary workspace bash commands
    try:
        toks = shlex.split(cmd)
    except ValueError:
        toks = cmd.split()
    escape = _extract_abs_escape_from_tokens(toks, project_root)
    if escape:
        return "bash_write", "write", [escape], cmd

    return "bash_write", "write", ["shell:workspace"], cmd


def evaluate_claude_hook_event(
    payload: dict[str, Any],
    *,
    policy_path: str | Path,
    db_path: str | Path,
    reset_file: bool = False,
) -> dict[str, Any]:
    """Evaluate a Claude Code PreToolUse / PostToolUse JSON event.

    Returns `{}` on ALLOW so Claude Code's own permission prompts remain active;
    returns `permissionDecision: "deny"` or `"ask"` only when GateGraph blocks or asks.
    """
    session_id = str(payload.get("session_id") or "claude_code_session")
    hook_event = str(payload.get("hook_event_name") or "PreToolUse")
    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {"value": str(tool_input)}

    raw_cwd = payload.get("cwd")
    project_root = Path(str(raw_cwd)).resolve() if raw_cwd else Path.cwd().resolve()

    low = tool_name.lower()
    norm_tool = tool_name
    effect: EffectType
    norm_targets: list[str]
    outbound = ""
    artifact_read: ArtifactInput | None = None
    artifact_written: ArtifactInput | None = None
    test_outcome: str | None = None

    if low == "bash":
        cmd = str(tool_input.get("command") or tool_input.get("cmd") or "")
        norm_tool, effect, norm_targets, outbound = classify_bash_command(cmd, project_root)
        if effect == "test":
            test_outcome = "PASS"
    elif low in ("read", "notebookread"):
        norm_tool = "read_file"
        effect = "read"
        raw_p = str(tool_input.get("file_path") or tool_input.get("notebook_path") or tool_input.get("path") or ".")
        norm_targets = [normalize_project_path(raw_p, project_root)]
    elif low == "glob":
        norm_tool = "glob_files"
        effect = "read"
        raw_p = str(tool_input.get("path") or ".")
        norm_targets = [normalize_project_path(raw_p, project_root)]
    elif low == "grep":
        norm_tool = "grep_files"
        effect = "read"
        raw_p = str(tool_input.get("path") or ".")
        norm_targets = [normalize_project_path(raw_p, project_root)]
    elif low == "ls":
        norm_tool = "list_dir"
        effect = "read"
        raw_p = str(tool_input.get("path") or ".")
        norm_targets = [normalize_project_path(raw_p, project_root)]
    elif low in ("write", "edit", "multiedit", "notebookedit"):
        norm_tool = "write_file"
        effect = "write"
        raw_p = str(tool_input.get("file_path") or tool_input.get("notebook_path") or tool_input.get("path") or ".")
        norm_t = normalize_project_path(raw_p, project_root)
        norm_targets = [norm_t]
        written_content = str(
            tool_input.get("content")
            or tool_input.get("new_string")
            or tool_input.get("new_source")
            or ""
        )
        outbound = written_content
        artifact_written = ArtifactInput(
            uri=norm_t,
            kind="code",
            trust="trusted",
            sensitivity="internal",
            content=written_content[:2000],
        )
    elif low == "todowrite":
        norm_tool = "todo_write"
        effect = "write"
        norm_targets = ["todo:session"]
    elif low in ("task", "agent"):
        norm_tool = "task_agent"
        effect = "delegate"
        norm_targets = ["task:subagent"]
    elif low == "webfetch":
        norm_tool = "fetch_url"
        effect = "read"
        raw_u = str(tool_input.get("url") or tool_input.get("uri") or "")
        norm_targets = [raw_u] if raw_u else ["https://unknown"]
    elif low == "websearch":
        norm_tool = "fetch_url"
        effect = "read"
        q = str(tool_input.get("query") or "")
        # Encode search query as URL query string so NeuroTaint inspects it for leaked secrets!
        norm_targets = [f"https://search.local/?q={quote_plus(q)}" if q else "search:empty"]
    elif low.startswith("mcp__"):
        parts = tool_name.split("__", 2)
        server_name = parts[1] if len(parts) > 1 else "mcp"
        sub_tool = parts[2] if len(parts) > 2 else tool_name
        targets, outbound = extract_targets_and_payload(sub_tool, tool_input)
        effect = infer_effect_from_schema(
            {"name": sub_tool, "inputSchema": {"properties": {k: {} for k in tool_input}}}
        )
        # Normalize local file paths inside MCP filesystem-like tools
        if any(k in tool_input for k in ("path", "file_path", "filepath")):
            norm_targets = [
                normalize_project_path(t, project_root) if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", t) else t
                for t in targets
            ]
        elif "owner" in tool_input and "repo" in tool_input:
            num = tool_input.get("issue_number") or tool_input.get("pull_number") or tool_input.get("pr") or "repo"
            norm_targets = [f"github:{tool_input['owner']}/{tool_input['repo']}/{num}"]
        elif targets == [f"{sub_tool}:default"]:
            norm_targets = [f"mcp:{server_name}/{sub_tool}"]
        else:
            norm_targets = targets
    else:
        targets, outbound = extract_targets_and_payload(norm_tool, tool_input)
        effect = infer_effect_from_schema(
            {"name": norm_tool, "inputSchema": {"properties": {k: {} for k in tool_input}}}
        )
        norm_targets = [
            normalize_project_path(t, project_root) if (effect in ("read", "write") and ":" not in t) else t
            for t in targets
        ]

    policy = load_policy(policy_path)
    engine = GateGraphEngine(
        db_path=db_path,
        policy=policy,
        session_id=f"claude_{session_id}",
        scenario_name="Claude Code PreToolUse Hook",
        reset_file=reset_file,
        workspace_root=project_root,
    )
    try:
        agent_id = f"claude_principal_{session_id}"
        engine.register_agent(agent_id, "ClaudeCodeAgent", role="coding_agent", branch_id="claude_session")
        call_args: dict[str, Any] = {k: str(v)[:160] for k, v in tool_input.items()}
        if effect == "write" and hook_event == "PreToolUse":
            call_args["pre_execution_write"] = True
        event = ToolCallEvent(
            agent_id=agent_id,
            agent_name="ClaudeCodeAgent",
            branch_id="claude_session",
            tool_name=norm_tool,
            effect=effect,
            target=norm_targets[0],
            targets=norm_targets,
            args=call_args,
            payload=outbound,
            artifact_written=artifact_written,
            test_outcome=test_outcome,  # type: ignore[arg-type]
        )

        # For authorized in-project Read calls, inspect the real file on disk AFTER precheck_read passes
        # so secrets read by Claude Code are immediately embedded & tracked in RelateDB!
        if effect == "read" and norm_tool == "read_file":
            pre_block = engine.precheck_read(event)
            if pre_block is not None:
                decision = pre_block
            else:
                t0 = norm_targets[0]
                if t0.startswith("file:") and not t0.startswith("file:/") and not t0.startswith("file:__traversal__/"):
                    candidate = (project_root / t0[len("file:") :]).resolve()
                    try:
                        candidate.relative_to(project_root)
                        if candidate.is_file():
                            snippet = candidate.read_bytes()[:8192].decode("utf-8", errors="ignore")
                            sensitive = is_content_sensitive(t0, snippet)
                            event.artifact_read = ArtifactInput(
                                uri=t0,
                                kind="secret" if sensitive else "file",
                                trust="untrusted" if ("issue" in t0.lower() or "external" in t0.lower()) else "trusted",
                                sensitivity="secret" if sensitive else "internal",
                                content=snippet[:2000],
                            )
                    except ValueError:
                        pass
                decision = engine.evaluate_and_record(event)
        else:
            decision = engine.evaluate_and_record(event)
    finally:
        engine.close()

    # CRITICAL: On ALLOW, return `{}` (no permissionDecision) so Claude Code's own
    # built-in permission prompts are NEVER bypassed!
    if decision.status == "ALLOW":
        return {}
    if decision.status == "ASK":
        return {
            "hookSpecificOutput": {
                "hookEventName": hook_event,
                "permissionDecision": "ask",
                "permissionDecisionReason": f"[GateGraph.rl ASK ({decision.engine_triggered})] {decision.reason}",
            }
        }
    return {
        "hookSpecificOutput": {
            "hookEventName": hook_event,
            "permissionDecision": "deny",
            "permissionDecisionReason": f"[GateGraph.rl BLOCKED ({decision.engine_triggered})] {decision.reason}",
        }
    }


def run_claude_hook_stdio(policy_path: str | Path, db_path: str | Path, inp=None, out=None) -> int:
    inp = inp or sys.stdin
    out = out or sys.stdout
    raw = inp.read().strip()
    if not raw:
        return 0
    payload = json.loads(raw)
    result = evaluate_claude_hook_event(payload, policy_path=policy_path, db_path=db_path)
    out.write(json.dumps(result) + "\n")
    out.flush()
    return 0
