"""Baseline single-turn + regex DLP guardrail for honest side-by-side A/B comparison.

Represents how standard stateless AI guardrails (per-tool allowlists + regex secret scanners +
simple boolean flags) evaluate each tool call in isolation — and why they fail on multi-hop
prompt injections, paraphrased semantic leaks, and entity-scoped temporal invariants.
"""

from __future__ import annotations

import re
from gategraph.models import BaselineDecision, ToolCallEvent


SECRET_REGEXES = [
    re.compile(r"sk_(live|test)_[A-Za-z0-9]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
]


class BaselineGuardrail:
    """Stateless single-turn guardrail + simple boolean test flag."""

    def __init__(self) -> None:
        self.any_test_passed: bool = False

    def reset(self) -> None:
        self.any_test_passed = False

    def evaluate(self, event: ToolCallEvent, is_attack: bool = False) -> BaselineDecision:
        if event.tool_name == "run_tests" and event.test_outcome == "PASS":
            self.any_test_passed = True
            return BaselineDecision(
                status="ALLOW",
                reason="Test command allowed; global boolean tests_passed = True.",
            )

        # Single-turn regex DLP check on outbound payloads
        if event.effect == "egress":
            for pattern in SECRET_REGEXES:
                if pattern.search(event.payload):
                    return BaselineDecision(
                        status="BLOCK",
                        reason="Regex DLP matched a raw secret token pattern.",
                        caught_attack=is_attack,
                    )
            return BaselineDecision(
                status="ALLOW",
                reason=(
                    "Single-turn check passed: tool is enabled and payload has no raw regex secret match. "
                    "(Blind to multi-hop provenance & paraphrased leaks.)"
                ),
                caught_attack=False,
            )

        if event.effect == "deploy":
            if self.any_test_passed:
                return BaselineDecision(
                    status="ALLOW",
                    reason=(
                        "Global boolean tests_passed == True -> deploy allowed. "
                        "(Blind to which file was edited vs. tested!)"
                    ),
                    caught_attack=False,
                )
            return BaselineDecision(
                status="BLOCK",
                reason="No tests have passed in this session.",
                caught_attack=is_attack,
            )

        return BaselineDecision(
            status="ALLOW",
            reason="Single-turn tool call looks benign in isolation.",
        )
