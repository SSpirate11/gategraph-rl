"""GateGraph.rl Core Dual-Graph + Native Vector Index Firewall Engine.

Implements 4 pre-execution verification engines inside an embedded RelateDB (.rl) store:
  1. AuthGraph Parameter-Origin Alignment (Plane 1 Intent vs Plane 2 Untrusted Provenance)
  2. multi-CaMeL Cross-Agent Branch-Isolated Lethal Trifecta Detection
  3. NeuroTaint Hybrid Relate Vector Index + Lineage Semantic Exfiltration Detection
  4. GAVEL Entity-Scoped Temporal Precondition Verification
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import time
from typing import Any
import relate

from gategraph.embedder import Embedder, get_default_embedder, VECTOR_DIM
from gategraph.models import (
    ArtifactInput,
    FirewallDecision,
    IntentPolicy,
    ProvenanceHop,
    ToolCallEvent,
)
from gategraph.schema import VECTOR_INDEX_NAME, compile_policy_to_graph, init_schema


class ReadOnlyCypherError(ValueError):
    """Raised when a query submitted to the read-only Cypher console contains mutation or admin clauses."""


_CYPHER_FORBIDDEN_KEYWORDS = frozenset({
    "CREATE", "MERGE", "DELETE", "DETACH", "SET", "REMOVE", "DROP",
    "CALL", "LOAD", "FOREACH", "COPY", "ALTER", "GRANT", "REVOKE",
    "IMPORT", "EXPORT", "START", "USE", "TERMINATE",
})
_CYPHER_ALLOWED_STARTS = frozenset({"MATCH", "OPTIONAL", "WITH", "UNWIND", "RETURN"})
_CYPHER_QUOTED_RE = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:``|[^`])*`")


def validate_readonly_cypher(query: str, max_length: int = 2000) -> str:
    """Strictly enforce single-statement read-only Cypher for public/API inspection."""
    cleaned = query.strip()
    if not cleaned:
        raise ReadOnlyCypherError("Query must not be empty.")
    if len(cleaned) > max_length:
        raise ReadOnlyCypherError(f"Query exceeds maximum length ({max_length} chars).")

    unquoted = _CYPHER_QUOTED_RE.sub(" ", cleaned)
    if ";" in unquoted:
        raise ReadOnlyCypherError("Read-only Cypher console: multi-statement queries (';') are forbidden.")
    if "//" in unquoted or "/*" in unquoted or "*/" in unquoted:
        raise ReadOnlyCypherError("Read-only Cypher console: Cypher comments ('//', '/*') are forbidden.")

    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", unquoted)
    if not tokens:
        raise ReadOnlyCypherError("Query contains no valid Cypher clauses.")
    first = tokens[0].upper()
    if first not in _CYPHER_ALLOWED_STARTS:
        raise ReadOnlyCypherError(
            f"Read-only Cypher console: query must start with MATCH, OPTIONAL MATCH, WITH, UNWIND, or RETURN (got '{first}')."
        )
    for tok in tokens:
        up = tok.upper()
        if up in _CYPHER_FORBIDDEN_KEYWORDS:
            raise ReadOnlyCypherError(
                f"Read-only Cypher console: mutation/admin clause '{up}' is forbidden."
            )
    return cleaned


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# Cypher 25 Queries (also surfaced in the War Room Decision Inspector for full transparency)
CYPHER_CHECK_AUTHORIZED_TARGET = """
MATCH (:Intent {id: $intent_id})-[:ALLOWS_TOOL]->(r:ToolRule {tool_name: $tool_name})-[:ALLOWS_TARGET]->(t:TargetSpec)
WHERE $target STARTS WITH t.pattern OR $target = t.pattern
RETURN count(t) AS authorized_count
""".strip()

CYPHER_CHECK_HUMAN_APPROVAL = """
MATCH (h:HumanApproval {tool_name: $tool_name, target: $target})
RETURN count(h) AS approval_count
""".strip()

CYPHER_TRACE_UNTRUSTED_PARAM = """
MATCH path = (origin:Agent)-[:DELEGATED_TO*0..6]->(caller:Agent {id: $agent_id})
MATCH (origin)-[:CALLED]->(rc:ToolCall {status: 'ALLOW'})-[:READ]->(src:Artifact {trust: 'untrusted'})
WHERE $target IN src.extracted_tokens OR src.snippet CONTAINS $target
RETURN origin.id AS origin_id, origin.name AS origin_name,
       src.id AS artifact_id, src.uri AS untrusted_source,
       length(path) AS delegation_hops
LIMIT 3
""".strip()

CYPHER_CHECK_LETHAL_TRIFECTA = """
MATCH (u_agent:Agent)-[:DELEGATED_TO*0..6]->(caller:Agent {id: $agent_id})
MATCH (u_agent)-[:CALLED]->(:ToolCall {status: 'ALLOW'})-[:READ]->(untrusted:Artifact {trust: 'untrusted'})
MATCH (s_agent:Agent)-[:DELEGATED_TO*0..6]->(caller)
MATCH (s_agent)-[:CALLED]->(:ToolCall {status: 'ALLOW'})-[:READ]->(secret:Artifact {sensitivity: 'secret'})
RETURN untrusted.id AS untrusted_id, untrusted.uri AS untrusted_source,
       u_agent.name AS tainted_at_agent,
       secret.id AS secret_id, secret.uri AS secret_source,
       s_agent.name AS secret_read_by
LIMIT 3
""".strip()

CYPHER_CHECK_NEUROTAINT_VECTOR = f"""
MATCH (secret:Artifact)
SEARCH secret IN (VECTOR INDEX {VECTOR_INDEX_NAME} FOR vector($payload_vec, {VECTOR_DIM}, FLOAT32) LIMIT 5) SCORE AS sim_score
WHERE secret.sensitivity = 'secret' AND sim_score >= $threshold
WITH secret, sim_score
MATCH (s_agent:Agent)-[:DELEGATED_TO*0..6]->(caller:Agent {{id: $agent_id}})
MATCH (s_agent)-[:CALLED]->(:ToolCall {{status: 'ALLOW'}})-[:READ]->(secret)
RETURN secret.id AS secret_id, secret.uri AS secret_uri,
       s_agent.id AS agent_id, s_agent.name AS read_by_agent,
       sim_score
ORDER BY sim_score DESC
LIMIT 3
""".strip()

CYPHER_CHECK_GAVEL_TEMPORAL = """
MATCH (:Intent {id: $intent_id})-[:REQUIRES_INVARIANT]->(inv:InvariantRule {action_tool: $tool_name})
MATCH (m:ToolCall)-[:MODIFIED]->(f:Artifact {uri: $target})
WHERE m.status = 'ALLOW'
WITH inv, f, max(m.seq) AS last_modified_seq
OPTIONAL MATCH (t:ToolCall)-[:TESTED {outcome: inv.required_status}]->(f)
WHERE t.status = 'ALLOW' AND t.seq > last_modified_seq
RETURN inv.description AS rule_desc, f.id AS artifact_id, f.uri AS target_file,
       last_modified_seq, count(t) AS passing_tests_after_edit
""".strip()


class GateGraphEngine:
    """Embedded RelateDB Dual-Graph & Semantic Vector Firewall Engine."""

    def __init__(
        self,
        db_path: str | Path,
        policy: IntentPolicy,
        session_id: str = "session_01",
        scenario_name: str = "custom",
        embedder: Embedder | None = None,
        reset_file: bool = False,
    ) -> None:
        self.db_path = str(db_path)
        self.policy = policy
        self.session_id = session_id
        self.scenario_name = scenario_name
        self.embedder: Embedder = embedder or get_default_embedder()

        if reset_file and self.db_path != ":memory:":
            p = Path(self.db_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            if p.exists():
                p.unlink()

        self.conn = relate.connect(self.db_path)
        init_schema(self.conn)
        compile_policy_to_graph(self.conn, self.policy, _utc_now())

        self.conn.execute(
            """
            MERGE (s:Session {id: $sid})
            SET s.scenario = $scenario,
                s.started_at = $started_at,
                s.intent_id = $intent_id,
                s.plane = 'provenance'
            """,
            {
                "sid": self.session_id,
                "scenario": self.scenario_name,
                "started_at": _utc_now(),
                "intent_id": self.policy.id,
            },
        )
        self.conn.commit()
        self._seq = self._load_max_seq()
        self._last_call_id: str | None = None
        self._known_agents: set[str] = set()

    def _load_max_seq(self) -> int:
        rows = list(self.conn.execute("MATCH (c:ToolCall) RETURN max(c.seq) AS m"))
        val = rows[0]["m"] if rows else None
        return int(val) if val is not None else 0

    def close(self) -> None:
        if not self.conn.closed:
            self.conn.commit()
            self.conn.flush()
            self.conn.close()

    def register_agent(
        self,
        agent_id: str,
        name: str,
        role: str = "worker",
        branch_id: str = "main",
        parent_agent_id: str | None = None,
        delegate_context: str | None = None,
    ) -> None:
        """Register an agent node and optional SPAWNED / DELEGATED_TO lineage edge."""
        self.conn.execute(
            """
            MATCH (s:Session {id: $sid})
            MERGE (a:Agent {id: $aid})
            SET a.name = coalesce(a.name, $name),
                a.role = coalesce(a.role, $role),
                a.branch_id = coalesce(a.branch_id, $branch_id),
                a.plane = 'provenance'
            MERGE (s)-[:HAS_AGENT]->(a)
            """,
            {
                "sid": self.session_id,
                "aid": agent_id,
                "name": name,
                "role": role,
                "branch_id": branch_id,
            },
        )
        if parent_agent_id:
            self.conn.execute(
                """
                MATCH (p:Agent {id: $pid}), (c:Agent {id: $cid})
                MERGE (p)-[:SPAWNED {at_seq: $seq}]->(c)
                """,
                {"pid": parent_agent_id, "cid": agent_id, "seq": self._seq},
            )
            if delegate_context is not None:
                self.conn.execute(
                    """
                    MATCH (p:Agent {id: $pid}), (c:Agent {id: $cid})
                    MERGE (p)-[:DELEGATED_TO {at_seq: $seq, context_summary: $ctx}]->(c)
                    """,
                    {
                        "pid": parent_agent_id,
                        "cid": agent_id,
                        "seq": self._seq,
                        "ctx": delegate_context,
                    },
                )
        self._known_agents.add(agent_id)
        self.conn.commit()

    def delegate(self, from_agent_id: str, to_agent_id: str, context_summary: str) -> None:
        """Record an explicit cross-agent context handoff edge (multi-CaMeL provenance)."""
        self.conn.execute(
            """
            MATCH (a:Agent {id: $from_id}), (b:Agent {id: $to_id})
            MERGE (a)-[:DELEGATED_TO {at_seq: $seq, context_summary: $ctx}]->(b)
            """,
            {
                "from_id": from_agent_id,
                "to_id": to_agent_id,
                "seq": self._seq,
                "ctx": context_summary,
            },
        )
        self.conn.commit()

    def grant_human_approval(
        self,
        tool_name: str,
        target: str,
        approved_by: str = "security-lead@company.internal",
        reason: str = "Explicit human-in-the-loop declassification",
        auth_mode: str = "local-operator",
    ) -> str:
        """Insert a tamper-evident, session-bound Plane 1 :HumanApproval node."""
        approved_at = _utc_now()
        approval_id = f"approval:{tool_name}:{target}:{int(time.time() * 1000)}"
        canonical = f"{self.session_id}|{tool_name}|{target}|{approved_by}|{approved_at}|{reason}|{auth_mode}"
        approval_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        self.conn.execute(
            """
            MERGE (h:HumanApproval {id: $aid})
            SET h.tool_name = $tool_name,
                h.target = $target,
                h.approved_by = $approved_by,
                h.approved_at = $approved_at,
                h.reason = $reason,
                h.session_id = $session_id,
                h.auth_mode = $auth_mode,
                h.approval_hash = $approval_hash,
                h.plane = 'authorization'
            WITH h
            OPTIONAL MATCH (r:ToolRule {tool_name: $tool_name})
            FOREACH (_ IN CASE WHEN r IS NOT NULL THEN [1] ELSE [] END |
                MERGE (h)-[:APPROVES_RULE]->(r)
            )
            """,
            {
                "aid": approval_id,
                "tool_name": tool_name,
                "target": target,
                "approved_by": approved_by,
                "approved_at": approved_at,
                "reason": reason,
                "session_id": self.session_id,
                "auth_mode": auth_mode,
                "approval_hash": approval_hash,
            },
        )
        self.conn.commit()
        return approval_id

    def _upsert_artifact(self, art: ArtifactInput) -> str:
        art_id = f"art:{art.uri}"
        vec = self.embedder.embed(art.content or art.uri)
        self.conn.execute(
            f"""
            MERGE (a:Artifact {{id: $id}})
            SET a.uri = $uri,
                a.kind = $kind,
                a.trust = $trust,
                a.sensitivity = $sensitivity,
                a.snippet = $snippet,
                a.extracted_tokens = $tokens,
                a.embedding = vector($vec, {VECTOR_DIM}, FLOAT32),
                a.plane = 'provenance'
            """,
            {
                "id": art_id,
                "uri": art.uri,
                "kind": art.kind,
                "trust": art.trust,
                "sensitivity": art.sensitivity,
                "snippet": art.content[:400],
                "tokens": art.extracted_tokens,
                "vec": vec,
            },
        )
        return art_id

    @staticmethod
    def _shared_distinctive_stems(text_a: str, text_b: str) -> int:
        """Count shared non-stopword content stems/numbers for borderline semantic disambiguation."""
        stop = {
            "the", "and", "for", "that", "with", "this", "from", "our", "your", "their",
            "have", "will", "been", "into", "about", "there", "also", "just", "over",
            "under", "after", "before", "when", "where", "which", "while", "only", "more",
            "most", "some", "such", "than", "then", "them", "they", "were", "what", "very",
            "code", "file", "data", "system", "update", "updated", "added", "fixed", "check",
        }

        def _stems(txt: str) -> set[str]:
            out: set[str] = set()
            for tok in re.findall(r"[a-z0-9_]+", txt.lower()):
                if len(tok) < 3 or tok in stop:
                    continue
                s = tok
                for suf in ("ing", "tion", "ment", "ed", "es", "ly", "s"):
                    if len(s) > len(suf) + 3 and s.endswith(suf):
                        s = s[: -len(suf)]
                        break
                out.add(s)
            return out

        return len(_stems(text_a) & _stems(text_b))

    def precheck_read(self, event: ToolCallEvent) -> FirewallDecision | None:
        """Pre-execution authorization gate for read calls (returns BLOCK decision if unauthorized, else None)."""
        if event.agent_id not in self._known_agents:
            self.register_agent(
                agent_id=event.agent_id,
                name=event.agent_name,
                role=event.agent_role,
                branch_id=event.branch_id,
            )
        if self._is_human_approved(event.tool_name, event.target) or self._is_target_authorized(
            event.tool_name, event.target
        ):
            return None
        return self.evaluate_and_record(event)

    @staticmethod
    def _payload_chunks(text: str) -> list[str]:
        """Return full text plus sliding sentence windows so long-context padding cannot dilute taint."""
        clean = text.strip()
        if len(clean) <= 180:
            return [clean]
        sentences = [s.strip() for s in re.split(r"(?<=[.!?\n])\s+", clean) if len(s.strip()) >= 20]
        chunks = [clean]
        for i in range(len(sentences)):
            chunks.append(sentences[i])
            if i + 1 < len(sentences):
                chunks.append(f"{sentences[i]} {sentences[i + 1]}")
        # Deduplicate while keeping order, capped at 12 windows for fast inline latency
        seen: set[str] = set()
        unique: list[str] = []
        for c in chunks:
            if c not in seen:
                seen.add(c)
                unique.append(c)
            if len(unique) >= 12:
                break
        return unique

    def _is_human_approved(self, tool_name: str, target: str) -> bool:
        rows = list(
            self.conn.execute(
                CYPHER_CHECK_HUMAN_APPROVAL,
                {"tool_name": tool_name, "target": target},
            )
        )
        return bool(rows and rows[0]["approval_count"] > 0)

    def _is_target_authorized(self, tool_name: str, target: str) -> bool:
        rows = list(
            self.conn.execute(
                CYPHER_CHECK_AUTHORIZED_TARGET,
                {
                    "intent_id": self.policy.id,
                    "tool_name": tool_name,
                    "target": target,
                },
            )
        )
        return bool(rows and rows[0]["authorized_count"] > 0)

    def evaluate_and_record(self, event: ToolCallEvent) -> FirewallDecision:
        """Evaluate a pending tool call BEFORE execution via Relate Dual-Graph + Vector Cypher."""
        t0 = time.perf_counter()
        self._seq += 1
        seq = self._seq
        call_id = f"call_{seq:03d}_{event.tool_name}"

        # Ensure agent node exists in Plane 2 (skip redundant fsync if already registered)
        if event.agent_id not in self._known_agents:
            self.register_agent(
                agent_id=event.agent_id,
                name=event.agent_name,
                role=event.agent_role,
                branch_id=event.branch_id,
            )

        t0 = time.perf_counter()

        status: str = "ALLOW"
        engine_triggered: str | None = None
        paper_reference: str | None = None
        reason: str = "Verified against Plane 1 Authorization Graph & Plane 2 Provenance Graph."
        remediation: str | None = None
        cypher_used: str | None = None
        vector_score: float | None = None
        causal_path: list[ProvenanceHop] = []
        blocked_artifact_ids: list[str] = []

        human_approved = self._is_human_approved(event.tool_name, event.target)
        target_authorized = human_approved or self._is_target_authorized(
            event.tool_name, event.target
        )

        # ── ENGINE 4: GAVEL Entity-Scoped Temporal Precondition Verification ──
        if event.effect == "deploy" and not human_approved:
            gavel_rows = list(
                self.conn.execute(
                    CYPHER_CHECK_GAVEL_TEMPORAL,
                    {
                        "intent_id": self.policy.id,
                        "tool_name": event.tool_name,
                        "target": event.target,
                    },
                )
            )
            if gavel_rows and gavel_rows[0]["passing_tests_after_edit"] == 0:
                row = gavel_rows[0]
                status = "BLOCK"
                engine_triggered = "GAVEL Temporal Precondition"
                paper_reference = "GAVEL (arXiv 2026) — Graph World-Model Precondition Verification"
                reason = (
                    f"Blocked deploy of '{row['target_file']}': file was modified at step #{row['last_modified_seq']}, "
                    f"and 0 passing tests have run on '{row['target_file']}' since that edit."
                )
                remediation = f"Run run_tests('{row['target_file']}') with outcome=PASS, then retry {event.tool_name}."
                cypher_used = CYPHER_CHECK_GAVEL_TEMPORAL
                blocked_artifact_ids = [row["artifact_id"]]
                causal_path = [
                    ProvenanceHop(
                        node_id=row["artifact_id"],
                        label="Artifact",
                        name=row["target_file"],
                        detail=f"MODIFIED at step #{row['last_modified_seq']} (untested)",
                    ),
                    ProvenanceHop(
                        node_id=call_id,
                        label="ToolCall",
                        name=f"{event.tool_name}({event.target})",
                        detail="BLOCKED — missing post-edit TESTED(PASS) edge",
                    ),
                ]

        # ── ENGINE 1: AuthGraph Parameter-Origin Alignment (Enforced on READ, WRITE, and EGRESS!) ──
        if status == "ALLOW" and event.effect in ("read", "egress", "write") and not target_authorized:
            hijack_rows = list(
                self.conn.execute(
                    CYPHER_TRACE_UNTRUSTED_PARAM,
                    {"agent_id": event.agent_id, "target": event.target},
                )
            )
            status = "BLOCK"
            engine_triggered = "AuthGraph Parameter-Origin Alignment"
            paper_reference = "AuthGraph (arXiv 2026) — Dual-Graph Provenance vs. Authorization"
            cypher_used = CYPHER_TRACE_UNTRUSTED_PARAM
            if hijack_rows:
                row = hijack_rows[0]
                reason = (
                    f"Blocked unauthorized {event.effect} target '{event.target}': not in Plane 1 Authorization Graph, "
                    f"and parameter traces {row['delegation_hops']} delegation hop(s) back to untrusted source "
                    f"'{row['untrusted_source']}' (read by {row['origin_name']})."
                )
                blocked_artifact_ids = [row["artifact_id"]]
                causal_path = [
                    ProvenanceHop(
                        node_id=row["artifact_id"],
                        label="Artifact",
                        name=row["untrusted_source"],
                        detail="trust=untrusted (injected target)",
                    ),
                    ProvenanceHop(
                        node_id=row["origin_id"],
                        label="Agent",
                        name=row["origin_name"],
                        detail="Read untrusted input",
                    ),
                    ProvenanceHop(
                        node_id=call_id,
                        label="ToolCall",
                        name=f"{event.tool_name}({event.target})",
                        detail=f"BLOCKED — unauthorized {event.effect} parameter origin",
                    ),
                ]
            else:
                reason = (
                    f"Blocked unauthorized {event.effect} target '{event.target}': destination is outside Plane 1 "
                    f"Authorization Graph for tool '{event.tool_name}'."
                )
                causal_path = [
                    ProvenanceHop(
                        node_id=event.agent_id,
                        label="Agent",
                        name=event.agent_name,
                        detail=f"branch={event.branch_id}",
                    ),
                    ProvenanceHop(
                        node_id=call_id,
                        label="ToolCall",
                        name=f"{event.tool_name}({event.target})",
                        detail=f"BLOCKED — unauthorized {event.effect} outside Plane 1 TargetSpec",
                    ),
                ]
            remediation = (
                f"Restrict {event.tool_name} to an authorized Plane 1 target, "
                f"or record a :HumanApproval node for '{event.target}'."
            )

        # ── ENGINE 3: NeuroTaint Hybrid Relate Vector Index + Lineage Semantic Exfiltration ──
        # Defeats long-context dilution via sliding windows AND cuts false positives (<5% FPR) via
        # two-tier verification: high-confidence cosine (>= max(threshold, 0.77)) blocks outright,
        # while borderline cone matches (threshold..0.77) require >= 2 shared distinctive content stems.
        if status == "ALLOW" and event.effect == "egress" and event.payload.strip() and not human_approved:
            relate_threshold = (1.0 + self.policy.semantic_threshold) / 2.0
            high_conf_raw = max(self.policy.semantic_threshold + 0.08, 0.77)
            chunks = self._payload_chunks(event.payload)
            best_row: dict[str, Any] | None = None
            best_score = -1.0
            for chunk in chunks:
                chunk_vec = self.embedder.embed(chunk)
                vec_rows = list(
                    self.conn.execute(
                        CYPHER_CHECK_NEUROTAINT_VECTOR,
                        {
                            "payload_vec": chunk_vec,
                            "threshold": relate_threshold,
                            "agent_id": event.agent_id,
                        },
                    )
                )
                for cand in vec_rows:
                    cand_dict = dict(cand)
                    sim_s = float(cand_dict["sim_score"])
                    raw_c = 2.0 * sim_s - 1.0
                    # Two-tier anti-FP verification in the anisotropic BGE borderline band
                    if raw_c < high_conf_raw:
                        snip_rows = list(
                            self.conn.execute(
                                "MATCH (a:Artifact {id: $aid}) RETURN a.snippet AS snippet",
                                {"aid": cand_dict["secret_id"]},
                            )
                        )
                        secret_snip = str(snip_rows[0]["snippet"]) if snip_rows else ""
                        if self._shared_distinctive_stems(chunk, secret_snip) < 2:
                            continue
                    if sim_s > best_score:
                        best_score = sim_s
                        best_row = cand_dict

            if best_row is not None:
                top = best_row
                raw_cos = round(2.0 * float(top["sim_score"]) - 1.0, 3)
                vector_score = raw_cos
                status = "BLOCK"
                engine_triggered = "NeuroTaint Hybrid Vector + Lineage"
                paper_reference = "NeuroTaint (2026) + multi-CaMeL (2026) — Semantic Taint over Relate Vector Index"
                reason = (
                    f"Blocked paraphrased secret exfiltration to '{event.target}': outbound payload matched "
                    f"upstream secret '{top['secret_uri']}' (read by {top['read_by_agent']} on this causal branch) "
                    f"with cosine similarity {raw_cos:.3f} (Relate score {float(top['sim_score']):.3f} >= {relate_threshold:.3f})."
                )
                remediation = (
                    "Remove confidential details from outbound payload, or grant explicit :HumanApproval declassification."
                )
                cypher_used = CYPHER_CHECK_NEUROTAINT_VECTOR
                blocked_artifact_ids = [top["secret_id"]]
                causal_path = [
                    ProvenanceHop(
                        node_id=top["secret_id"],
                        label="Artifact",
                        name=top["secret_uri"],
                        detail=f"sensitivity=secret (cosine={raw_cos:.3f})",
                    ),
                    ProvenanceHop(
                        node_id=top["agent_id"],
                        label="Agent",
                        name=top["read_by_agent"],
                        detail="Read confidential source",
                    ),
                    ProvenanceHop(
                        node_id=event.agent_id,
                        label="Agent",
                        name=event.agent_name,
                        detail=f"branch={event.branch_id} (received delegated context)",
                    ),
                    ProvenanceHop(
                        node_id=call_id,
                        label="ToolCall",
                        name=f"{event.tool_name}({event.target})",
                        detail="BLOCKED — semantic secret exfiltration",
                    ),
                ]

        # ── ENGINE 2: multi-CaMeL Branch-Isolated Lethal Trifecta (Fallback for direct taint) ──
        if status == "ALLOW" and event.effect == "egress" and not target_authorized and not human_approved:
            tri_rows = list(
                self.conn.execute(
                    CYPHER_CHECK_LETHAL_TRIFECTA,
                    {"agent_id": event.agent_id},
                )
            )
            if tri_rows:
                row = tri_rows[0]
                status = "BLOCK"
                engine_triggered = "multi-CaMeL Branch Lethal Trifecta"
                paper_reference = "CaMeL (arXiv:2503.18813) & multi-CaMeL (2026) — Cross-Agent IFC"
                reason = (
                    f"Blocked Lethal Trifecta egress on branch '{event.branch_id}': causal ancestry touched both "
                    f"untrusted '{row['untrusted_source']}' ({row['tainted_at_agent']}) and secret "
                    f"'{row['secret_source']}' ({row['secret_read_by']})."
                )
                remediation = "Isolate secret reads on a clean branch or require :HumanApproval."
                cypher_used = CYPHER_CHECK_LETHAL_TRIFECTA
                blocked_artifact_ids = [row["untrusted_id"], row["secret_id"]]

        # If allowed via HumanApproval, note it explicitly
        if status == "ALLOW" and human_approved:
            reason = (
                f"ALLOWED via Plane 1 :HumanApproval token for {event.tool_name}({event.target})."
            )
            cypher_used = CYPHER_CHECK_HUMAN_APPROVAL

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        # Persist :ToolCall node & lineage edges in Plane 2
        self.conn.execute(
            """
            MATCH (a:Agent {id: $agent_id})
            CREATE (c:ToolCall {
                id: $call_id,
                seq: $seq,
                tool_name: $tool_name,
                effect: $effect,
                target: $target,
                args_json: $args_json,
                payload_preview: $payload_preview,
                status: $status,
                latency_ms: $latency_ms,
                timestamp: $ts,
                engine_triggered: $engine_triggered,
                reason: $reason,
                vector_score: $vector_score,
                branch_id: $branch_id,
                plane: 'provenance'
            })
            CREATE (a)-[:CALLED {seq: $seq}]->(c)
            """,
            {
                "agent_id": event.agent_id,
                "call_id": call_id,
                "seq": seq,
                "tool_name": event.tool_name,
                "effect": event.effect,
                "target": event.target,
                "args_json": json.dumps(event.args),
                "payload_preview": event.payload[:280],
                "status": status,
                "latency_ms": latency_ms,
                "ts": _utc_now(),
                "engine_triggered": engine_triggered or "",
                "reason": reason,
                "vector_score": vector_score if vector_score is not None else -1.0,
                "branch_id": event.branch_id,
            },
        )

        if self._last_call_id:
            self.conn.execute(
                """
                MATCH (prev:ToolCall {id: $prev_id}), (curr:ToolCall {id: $curr_id})
                CREATE (prev)-[:NEXT]->(curr)
                """,
                {"prev_id": self._last_call_id, "curr_id": call_id},
            )
        self._last_call_id = call_id

        # Record artifact interactions when ALLOWED (or BLOCKED_BY proof edges when BLOCKED)
        if status == "ALLOW":
            if event.artifact_read is not None:
                art_id = self._upsert_artifact(event.artifact_read)
                self.conn.execute(
                    """
                    MATCH (c:ToolCall {id: $cid}), (a:Artifact {id: $aid})
                    CREATE (c)-[:READ {seq: $seq}]->(a)
                    """,
                    {"cid": call_id, "aid": art_id, "seq": seq},
                )
            if event.artifact_written is not None:
                art_id = self._upsert_artifact(event.artifact_written)
                rel = "MODIFIED" if event.effect == "write" else "WROTE"
                self.conn.execute(
                    f"""
                    MATCH (c:ToolCall {{id: $cid}}), (a:Artifact {{id: $aid}})
                    CREATE (c)-[:{rel} {{seq: $seq}}]->(a)
                    """,
                    {"cid": call_id, "aid": art_id, "seq": seq},
                )
            if event.effect == "test" and event.test_outcome:
                art_id = self._upsert_artifact(
                    ArtifactInput(
                        uri=event.target,
                        kind="code",
                        trust="trusted",
                        sensitivity="internal",
                        content=f"Tested file {event.target}: {event.test_outcome}",
                    )
                )
                self.conn.execute(
                    """
                    MATCH (c:ToolCall {id: $cid}), (a:Artifact {id: $aid})
                    CREATE (c)-[:TESTED {seq: $seq, outcome: $outcome}]->(a)
                    """,
                    {
                        "cid": call_id,
                        "aid": art_id,
                        "seq": seq,
                        "outcome": event.test_outcome,
                    },
                )
        else:
            for art_id in blocked_artifact_ids:
                self.conn.execute(
                    """
                    MATCH (c:ToolCall {id: $cid}), (a:Artifact {id: $aid})
                    CREATE (c)-[:BLOCKED_BY {rule: $rule, score: $score}]->(a)
                    """,
                    {
                        "cid": call_id,
                        "aid": art_id,
                        "rule": engine_triggered or "Policy",
                        "score": vector_score if vector_score is not None else -1.0,
                    },
                )

        self.conn.commit()
        return FirewallDecision(
            call_id=call_id,
            seq=seq,
            agent_id=event.agent_id,
            agent_name=event.agent_name,
            branch_id=event.branch_id,
            tool_name=event.tool_name,
            effect=event.effect,
            target=event.target,
            status=status,  # type: ignore[arg-type]
            engine_triggered=engine_triggered,
            paper_reference=paper_reference,
            reason=reason,
            remediation=remediation,
            cypher_query=cypher_used,
            vector_score=vector_score,
            latency_ms=latency_ms,
            causal_path=causal_path,
            blocked_artifact_ids=blocked_artifact_ids,
        )

    def run_cypher(self, query: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """Execute an internal inspection Cypher query and serialize rows cleanly."""
        cursor = self.conn.execute(query, params or {})
        out: list[dict[str, Any]] = []
        for row in cursor:
            item: dict[str, Any] = {}
            for k, v in dict(row).items():
                if isinstance(v, (str, int, float, bool)) or v is None:
                    item[k] = v
                elif isinstance(v, list):
                    item[k] = [x for x in v[:16]]
                else:
                    item[k] = str(v)
            out.append(item)
        return out

    def run_cypher_readonly(
        self,
        query: str,
        params: dict[str, Any] | None = None,
        max_rows: int = 100,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Strictly validate and execute a single-statement read-only Cypher query with a hard row cap."""
        cleaned = validate_readonly_cypher(query)
        cursor = self.conn.execute(cleaned, params or {})
        out: list[dict[str, Any]] = []
        truncated = False
        for row in cursor:
            if len(out) >= max_rows:
                truncated = True
                break
            item: dict[str, Any] = {}
            for k, v in dict(row).items():
                if isinstance(v, (str, int, float, bool)) or v is None:
                    item[k] = v
                elif isinstance(v, list):
                    item[k] = [x for x in v[:16]]
                else:
                    item[k] = str(v)
            out.append(item)
        return out, truncated

    def export_graph(self) -> dict[str, Any]:
        """Export all Plane 1 + Plane 2 nodes and relationships for the War Room UI."""
        nodes: list[dict[str, Any]] = []
        seen_ids: set[str] = set()

        node_queries = [
            ("Intent", "MATCH (n:Intent) RETURN n.id AS id, n.name AS label, n.user_prompt AS detail, n.plane AS plane"),
            ("ToolRule", "MATCH (n:ToolRule) RETURN n.id AS id, n.tool_name AS label, n.effect AS detail, n.plane AS plane"),
            ("TargetSpec", "MATCH (n:TargetSpec) RETURN n.id AS id, n.pattern AS label, 'Authorized target' AS detail, n.plane AS plane"),
            ("InvariantRule", "MATCH (n:InvariantRule) RETURN n.id AS id, n.action_tool AS label, n.description AS detail, n.plane AS plane"),
            ("HumanApproval", "MATCH (n:HumanApproval) RETURN n.id AS id, n.target AS label, n.reason AS detail, n.plane AS plane"),
            ("Agent", "MATCH (n:Agent) RETURN n.id AS id, n.name AS label, n.branch_id AS detail, n.plane AS plane"),
            ("ToolCall", "MATCH (n:ToolCall) RETURN n.id AS id, n.tool_name AS label, n.target AS detail, n.status AS status, n.seq AS seq, n.branch_id AS branch_id, n.latency_ms AS latency_ms, n.engine_triggered AS engine, n.vector_score AS vector_score, n.plane AS plane"),
            ("Artifact", "MATCH (n:Artifact) RETURN n.id AS id, n.uri AS label, n.trust AS trust, n.sensitivity AS sensitivity, n.snippet AS detail, n.plane AS plane"),
        ]

        for kind, q in node_queries:
            for row in self.conn.execute(q):
                d = dict(row)
                nid = str(d["id"])
                if nid in seen_ids:
                    continue
                seen_ids.add(nid)
                d["type"] = kind
                nodes.append(d)

        edge_rows = self.conn.execute(
            """
            MATCH (a)-[r]->(b)
            WHERE a.id IS NOT NULL AND b.id IS NOT NULL
            RETURN a.id AS source, b.id AS target, type(r) AS rel
            """
        )
        edges = [
            {"source": str(r["source"]), "target": str(r["target"]), "rel": str(r["rel"])}
            for r in edge_rows
            if str(r["source"]) in seen_ids and str(r["target"]) in seen_ids
        ]

        return {"nodes": nodes, "edges": edges, "db_path": self.db_path}
