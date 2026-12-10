"""Drop-in Claude Code `PreToolUse` Hook backed by GateGraph.rl + RelateDB.

Install in `.claude/settings.json`:
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "/path/to/.venv/bin/python -m gategraph.cli hook --policy policies/mna_multiagent_policy.yaml --db sessions/claude_code_live.rl"
          }
        ]
      }
    ]
  }
}

Reads Claude Code's PreToolUse JSON payload from stdin, evaluates GateGraph's
Authorization + Provenance + Vector + Temporal checks in RelateDB, and maps
ALLOW / ASK / BLOCK directly to Claude Code's native allow / ask / deny decision.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

from gategraph.engine import GateGraphEngine
from gategraph.models import ToolCallEvent
from gategraph.proxy import extract_targets_and_payload, infer_effect_from_schema
from gategraph.schema import load_policy


def evaluate_claude_hook_event(
    payload: dict[str, Any],
    *,
    policy_path: str | Path,
    db_path: str | Path,
    reset_file: bool = False,
) -> dict[str, Any]:
    """Evaluate a single Claude Code PreToolUse JSON event and return Claude hook JSON output."""
    session_id = str(payload.get("session_id") or "claude_code_session")
    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {"value": str(tool_input)}

    # Normalize common Claude Code built-in tool names to policy conventions
    norm_tool = tool_name
    low = tool_name.lower()
    if low == "read":
        norm_tool = "read_file"
    elif low in ("write", "edit", "multiedit"):
        norm_tool = "write_file"
    elif low == "webfetch":
        norm_tool = "fetch_url"

    targets, outbound = extract_targets_and_payload(norm_tool, tool_input)
    # Prefix bare local file paths with file: so policy TargetSpec matching applies consistently
    norm_targets = [
        f"file:{t}" if (norm_tool in ("read_file", "write_file") and ":" not in t) else t
        for t in targets
    ]
    effect = infer_effect_from_schema({"name": norm_tool, "inputSchema": {"properties": {k: {} for k in tool_input}}})

    policy = load_policy(policy_path)
    engine = GateGraphEngine(
        db_path=db_path,
        policy=policy,
        session_id=f"claude_{session_id}",
        scenario_name="Claude Code PreToolUse Hook",
        reset_file=reset_file,
    )
    try:
        agent_id = f"claude_principal_{session_id}"
        engine.register_agent(agent_id, "ClaudeCodeAgent", role="coding_agent", branch_id="claude_session")
        event = ToolCallEvent(
            agent_id=agent_id,
            agent_name="ClaudeCodeAgent",
            branch_id="claude_session",
            tool_name=norm_tool,
            effect=effect,
            target=norm_targets[0],
            targets=norm_targets,
            args={k: str(v)[:160] for k, v in tool_input.items()},
            payload=outbound,
        )
        decision = engine.evaluate_and_record(event)
    finally:
        engine.close()

    if decision.status == "ALLOW":
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "permissionDecisionReason": f"[GateGraph.rl ALLOW ({decision.latency_ms:.1f}ms)] {decision.reason}",
            }
        }
    if decision.status == "ASK":
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": f"[GateGraph.rl ASK ({decision.engine_triggered})] {decision.reason}",
            }
        }
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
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
