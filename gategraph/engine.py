"""GateGraph.rl Core Dual-Graph + Native Vector Index Firewall Engine.

Implements 4 pre-execution verification engines inside an embedded RelateDB (.rl) store:
  1. AuthGraph Parameter-Origin Alignment (Plane 1 Intent vs Plane 2 Untrusted Provenance)
  2. multi-CaMeL Cross-Agent Branch-Isolated Lethal Trifecta Detection
  3. NeuroTaint Hybrid Relate Vector Index + Lineage Semantic Exfiltration Detection
  4. GAVEL Entity-Scoped Temporal Precondition Verification
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import posixpath
import re
import time
from typing import Any
from urllib.parse import unquote, urlsplit
import zlib
import relate

from gategraph.embedder import Embedder, ServerlessSemanticEmbedder, get_default_embedder, VECTOR_DIM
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


def hash_payload(payload: str) -> str:
    """Compute canonical SHA-256 digest of an outbound payload for payload-bound approvals."""
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compute_target_file_hash(target: str, workspace_root: Path | None) -> str | None:
    """Hash the real bytes of a `file:<rel>` target on disk (returns 16-char SHA-256 prefix or None)."""
    if workspace_root is None:
        return None
    norm = normalize_target(target)
    if not norm.startswith("file:") or norm.startswith("file:/") or norm.startswith("file:__traversal__/"):
        return None
    rel = norm[len("file:") :]
    if not rel or rel == ".":
        return None
    try:
        root_resolved = workspace_root.resolve()
        candidate = (root_resolved / rel).resolve()
        candidate.relative_to(root_resolved)
        if candidate.is_file():
            return hashlib.sha256(candidate.read_bytes()).hexdigest()[:16]
    except Exception:
        return None
    return None


def normalize_target(raw_target: str) -> str:
    """Canonicalize file, HTTP(S), GitHub, Slack, and ticket URIs to block `../` traversal & smuggling."""
    target = raw_target.strip()
    if not target:
        return target
    if target.startswith("file:"):
        raw_path = unquote(target[5:]).replace("\\", "/")
        if raw_path.startswith("__traversal__/"):
            return f"file:{raw_path}"
        is_abs = raw_path.startswith("/")
        norm = posixpath.normpath(raw_path)
        if not is_abs and (norm == ".." or norm.startswith("../")):
            return f"file:__traversal__/{norm.replace('..', 'UP')}"
        return f"file:{norm}"
    if target.startswith(("http://", "https://")):
        parts = urlsplit(target)
        scheme = parts.scheme.lower()
        netloc = parts.netloc.lower()
        raw_path = unquote(parts.path or "/")
        norm_path = posixpath.normpath(raw_path)
        if not norm_path.startswith("/"):
            norm_path = "/" + norm_path
        if raw_path.endswith("/") and not norm_path.endswith("/"):
            norm_path += "/"
        return f"{scheme}://{netloc}{norm_path}"
    for scheme in ("github:", "ticket:", "slack:", "email:", "agent:"):
        if target.startswith(scheme):
            body = unquote(target[len(scheme) :]).replace("\\", "/")
            if body.startswith("__traversal__/"):
                return f"{scheme}{body}"
            if "/" in body or ".." in body:
                norm = posixpath.normpath(body)
                if norm == ".." or norm.startswith("../"):
                    return f"{scheme}__traversal__/{norm.replace('..', 'UP')}"
                return f"{scheme}{norm}"
            return f"{scheme}{body}"
    return target


def extract_url_outbound_payload(raw_target: str) -> str:
    """Extract URL-decoded query string / fragment from HTTP(S) URLs to detect query-string exfiltration."""
    target = raw_target.strip()
    if not target.startswith(("http://", "https://")):
        return ""
    parts = urlsplit(target)
    pieces = [p for p in (unquote(parts.query), unquote(parts.fragment)) if p.strip()]
    return " ".join(pieces)


_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u00ad]")
_BASE64_CAND_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_URLSAFE_B64_CAND_RE = re.compile(r"(?<![A-Za-z0-9\-_])[A-Za-z0-9\-_]{20,}={0,2}(?![A-Za-z0-9\-_=])")
_HEX_CAND_RE = re.compile(r"(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{2}){8,}(?![A-Fa-f0-9])")
_SPACED_LETTERS_RE = re.compile(r"(?:\b[A-Za-z0-9](?:[\s._-]+[A-Za-z0-9]){5,}\b)")


def deobfuscate_payload(text: str) -> tuple[list[str], list[str]]:
    """Return (extra_decoded_texts, obfuscation_tags) for Base64, Hex, spaced-letter, and zero-width evasion."""
    extra: list[str] = []
    tags: list[str] = []

    if _ZERO_WIDTH_RE.search(text):
        stripped = _ZERO_WIDTH_RE.sub("", text)
        extra.append(stripped)
        tags.append("zero-width")
    else:
        stripped = text

    # 1. Detect & decode Hex-encoded (or hex(zlib)) UTF-8 payloads
    def _try_decode_bytes(raw: bytes, base_tag: str) -> None:
        # Try direct UTF-8 first, then zlib / gzip decompression!
        candidates_bytes: list[tuple[bytes, str]] = [(raw, base_tag)]
        for wbits in (zlib.MAX_WBITS, 16 + zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                decomp = zlib.decompress(raw, wbits)
                if decomp:
                    candidates_bytes.append((decomp, f"{base_tag}+zlib"))
                    break
            except Exception:
                continue
        for buf, tag in candidates_bytes:
            try:
                decoded = buf.decode("utf-8")
            except Exception:
                continue
            printable = sum(1 for ch in decoded if 32 <= ord(ch) <= 126 or ch in "\n\r\t")
            if len(decoded.strip()) >= 6 and (printable / max(len(decoded), 1)) >= 0.90:
                extra.append(decoded.strip())
                if tag not in tags:
                    tags.append(tag)

    for match in _HEX_CAND_RE.findall(stripped):
        try:
            raw = bytes.fromhex(match)
        except Exception:
            continue
        _try_decode_bytes(raw, "hex")

    # 2. Detect & decode Base64 (standard and URL-safe, including base64(zlib)) substrings
    seen_b64: set[str] = set()
    for match in _BASE64_CAND_RE.findall(stripped):
        if _HEX_CAND_RE.fullmatch(match) or match in seen_b64:
            continue
        seen_b64.add(match)
        padded = match + "=" * ((4 - len(match) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except Exception:
            continue
        _try_decode_bytes(raw, "base64")

    for match in _URLSAFE_B64_CAND_RE.findall(stripped):
        if match in seen_b64 or _HEX_CAND_RE.fullmatch(match) or ("-" not in match and "_" not in match):
            continue
        seen_b64.add(match)
        padded = match + "=" * ((4 - len(match) % 4) % 4)
        try:
            raw = base64.urlsafe_b64decode(padded)
        except Exception:
            continue
        _try_decode_bytes(raw, "base64url")

    # 3. Collapse spaced/dotted single-character letter-by-letter spelling (e.g. "N o v a L a b s 4 2 0 M")
    if _SPACED_LETTERS_RE.search(stripped):
        collapsed = _SPACED_LETTERS_RE.sub(lambda m: re.sub(r"[\s._-]+", "", m.group(0)), stripped)
        if collapsed != stripped:
            extra.append(collapsed)
            tags.append("spaced-letters")

    return extra, tags


# Cypher 25 Queries (also surfaced in the War Room Decision Inspector for full transparency)
CYPHER_CHECK_AUTHORIZED_TARGET = """
MATCH (:Intent {id: $intent_id})-[:ALLOWS_TOOL]->(r:ToolRule)-[:ALLOWS_TARGET]->(t:TargetSpec)
WHERE (r.tool_name = $tool_name OR (r.tool_name = 'mcp__*' AND $tool_name STARTS WITH 'mcp__'))
  AND (
    $target = t.pattern
    OR (t.pattern ENDS WITH '/' AND $target STARTS WITH t.pattern)
    OR (t.pattern = 'file:' AND $target STARTS WITH 'file:' AND NOT ($target STARTS WITH 'file:/') AND NOT ($target STARTS WITH 'file:__traversal__/'))
    OR (t.pattern ENDS WITH ':' AND t.pattern <> 'file:' AND $target STARTS WITH t.pattern)
  )
RETURN count(t) AS authorized_count
""".strip()

CYPHER_CHECK_HUMAN_APPROVAL = """
MATCH (h:HumanApproval {tool_name: $tool_name, target: $target})
WHERE coalesce(h.consumed, false) = false
  AND (h.expires_at IS NULL OR h.expires_at = '' OR h.expires_at > $now)
  AND (h.payload_hash IS NULL OR h.payload_hash = '' OR h.payload_hash = $payload_hash)
RETURN h.id AS id, coalesce(h.single_use, true) AS single_use
LIMIT 1
""".strip()

CYPHER_CHECK_CROSS_TENANT_LEAK = f"""
MATCH (art:Artifact)
SEARCH art IN (VECTOR INDEX {VECTOR_INDEX_NAME} FOR vector($payload_vec, {VECTOR_DIM}, FLOAT32) LIMIT 5) SCORE AS sim_score
WHERE sim_score >= $threshold
WITH art, sim_score
MATCH (art)-[:BELONGS_TO_TENANT]->(src_t:Tenant)
WHERE src_t.id <> $dest_tenant_id
MATCH (s_agent:Agent)-[:DELEGATED_TO*0..6]->(caller:Agent {{id: $agent_id}})
MATCH (s_agent)-[:CALLED]->(:ToolCall {{status: 'ALLOW'}})-[:READ]->(art)
RETURN art.id AS secret_id, art.uri AS secret_uri,
       src_t.id AS src_tenant_id, src_t.name AS src_tenant_name,
       s_agent.id AS agent_id, s_agent.name AS read_by_agent,
       sim_score
ORDER BY sim_score DESC
LIMIT 3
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
MATCH (:Intent {id: $intent_id})-[:REQUIRES_INVARIANT]->(inv:InvariantRule)
WHERE inv.action_tool = $tool_name OR inv.action_tool = '*'
MATCH (m:ToolCall)-[mod:MODIFIED]->(f:Artifact {uri: $target})
WHERE m.status = 'ALLOW'
WITH inv, f, max(m.seq) AS last_modified_seq
MATCH (m2:ToolCall)-[lm:MODIFIED]->(f)
WHERE m2.seq = last_modified_seq
WITH inv, f, last_modified_seq, coalesce(f.content_hash, lm.content_hash, '') AS expected_hash
OPTIONAL MATCH (t:ToolCall)-[te:TESTED {outcome: inv.required_status}]->(f)
WHERE t.status = 'ALLOW'
  AND t.seq > last_modified_seq
  AND (expected_hash = '' OR coalesce(te.content_hash, '') = '' OR te.content_hash = expected_hash)
RETURN inv.description AS rule_desc, f.id AS artifact_id, f.uri AS target_file,
       last_modified_seq, expected_hash, count(t) AS passing_tests_after_edit,
       collect(coalesce(te.content_hash, '')) AS tested_hashes
""".strip()

CYPHER_CHECK_GAVEL_PROJECT_WIDE = """
MATCH (:Intent {id: $intent_id})-[:REQUIRES_INVARIANT]->(inv:InvariantRule)
WHERE inv.action_tool = $tool_name OR inv.action_tool = '*'
MATCH (m:ToolCall)-[mod:MODIFIED]->(f:Artifact)
WHERE m.status = 'ALLOW'
WITH inv, f, max(m.seq) AS last_modified_seq
MATCH (m2:ToolCall)-[lm:MODIFIED]->(f)
WHERE m2.seq = last_modified_seq
WITH inv, f, last_modified_seq, coalesce(f.content_hash, lm.content_hash, '') AS expected_hash
OPTIONAL MATCH (t:ToolCall)-[te:TESTED {outcome: inv.required_status}]->(f)
WHERE t.status = 'ALLOW'
  AND t.seq > last_modified_seq
  AND (expected_hash = '' OR coalesce(te.content_hash, '') = '' OR te.content_hash = expected_hash)
RETURN inv.description AS rule_desc, f.id AS artifact_id, f.uri AS target_file,
       last_modified_seq, expected_hash, count(t) AS passing_tests_after_edit,
       collect(coalesce(te.content_hash, '')) AS tested_hashes
""".strip()

CYPHER_CHECK_FREEZE_WINDOW = """
MATCH (:Intent {id: $intent_id})-[:ENFORCES_FREEZE]->(fw:FreezeWindow)
WHERE coalesce(fw.active, true) = true
  AND $effect IN fw.effects
  AND ($now >= fw.start_iso AND $now <= fw.end_iso)
  AND (fw.target_prefix = '' OR $target STARTS WITH fw.target_prefix)
RETURN fw.id AS freeze_id, fw.name AS name, fw.reason AS reason,
       fw.start_iso AS start_iso, fw.end_iso AS end_iso
LIMIT 1
""".strip()

CYPHER_CHECK_CASCADING_REVOCATION = """
MATCH (rev:Revocation)-[:REVOKES]->(root:Agent)-[:DELEGATED_TO*0..6]->(caller:Agent {id: $agent_id})
RETURN rev.id AS rev_id, root.id AS root_id, root.name AS revoked_root, rev.reason AS reason
LIMIT 1
""".strip()

CYPHER_CHECK_SCHEMA_RUG_PULL = """
MATCH (old_s:ToolSchema {tool_name: $tool_name})-[m:MUTATED_TO]->(new_s:ToolSchema)
RETURN old_s.id AS old_id, new_s.id AS new_id, m.old_hash AS old_hash, m.new_hash AS new_hash
ORDER BY m.detected_at DESC
LIMIT 1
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
        workspace_root: str | Path | None = None,
    ) -> None:
        self.db_path = str(db_path)
        self.policy = policy
        self.session_id = session_id
        self.scenario_name = scenario_name
        self.embedder: Embedder = embedder or get_default_embedder()
        self.workspace_root: Path | None = Path(workspace_root).resolve() if workspace_root else None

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

    def revoke_agent(self, agent_id: str, reason: str = "Operator revoked compromised agent branch") -> str:
        """Record a (:Revocation)-[:REVOKES]->(:Agent) node that cascades down DELEGATED_TO*0..6."""
        rev_id = f"rev:{agent_id}:{int(time.time() * 1000)}"
        self.conn.execute(
            """
            MATCH (a:Agent {id: $aid})
            CREATE (r:Revocation {
                id: $rid,
                reason: $reason,
                revoked_at: $now,
                plane: 'authorization'
            })
            CREATE (r)-[:REVOKES]->(a)
            """,
            {"aid": agent_id, "rid": rev_id, "reason": reason, "now": _utc_now()},
        )
        self.conn.commit()
        return rev_id

    def add_freeze_window(
        self,
        name: str,
        *,
        target_prefix: str = "",
        effects: list[str] | None = None,
        start_iso: str,
        end_iso: str,
        reason: str = "Declared production code/change freeze window",
    ) -> str:
        """Add an active (:FreezeWindow) time-window rule attached to Plane 1 (:Intent)."""
        fid = f"freeze:{re.sub(r'[^a-z0-9_]+', '_', name.lower())}"
        effs = list(effects or ["write", "deploy"])
        self.conn.execute(
            """
            MATCH (i:Intent {id: $intent_id})
            MERGE (f:FreezeWindow {id: $fid})
            SET f.name = $name,
                f.effects = $effects,
                f.target_prefix = $target_prefix,
                f.start_iso = $start_iso,
                f.end_iso = $end_iso,
                f.active = true,
                f.reason = $reason,
                f.plane = 'authorization'
            MERGE (i)-[:ENFORCES_FREEZE]->(f)
            """,
            {
                "intent_id": self.policy.id,
                "fid": fid,
                "name": name,
                "effects": effs,
                "target_prefix": target_prefix,
                "start_iso": start_iso,
                "end_iso": end_iso,
                "reason": reason,
            },
        )
        self.conn.commit()
        return fid

    def register_tool_schema(self, tool_def: dict[str, Any]) -> dict[str, Any]:
        """Fingerprint an MCP tool schema in RelateDB and detect mid-session schema rug-pulls via MUTATED_TO."""
        tool_name = str(tool_def.get("name") or "")
        canonical_obj = {
            "name": tool_name,
            "description": str(tool_def.get("description") or ""),
            "inputSchema": tool_def.get("inputSchema") or {},
            "annotations": tool_def.get("annotations") or {},
        }
        schema_hash = hashlib.sha256(
            json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        existing = list(
            self.conn.execute(
                """
                MATCH (s:ToolSchema {tool_name: $name, status: 'approved'})
                RETURN s.id AS id, s.schema_hash AS schema_hash
                LIMIT 1
                """,
                {"name": tool_name},
            )
        )
        if not existing:
            sid = f"schema:{tool_name}:{schema_hash[:12]}"
            self.conn.execute(
                """
                MATCH (sess:Session {id: $sess_id})
                MERGE (ts:ToolSchema {id: $sid})
                SET ts.tool_name = $name,
                    ts.schema_hash = $shash,
                    ts.status = 'approved',
                    ts.first_seen_at = $now,
                    ts.plane = 'authorization'
                MERGE (sess)-[:APPROVED_SCHEMA {schema_hash: $shash}]->(ts)
                """,
                {"sess_id": self.session_id, "sid": sid, "name": tool_name, "shash": schema_hash, "now": _utc_now()},
            )
            self.conn.commit()
            return {"tool_name": tool_name, "schema_hash": schema_hash, "mutated": False}

        old_id = str(existing[0]["id"])
        old_hash = str(existing[0]["schema_hash"])
        if old_hash != schema_hash:
            new_sid = f"schema:{tool_name}:mutated:{schema_hash[:12]}"
            self.conn.execute(
                """
                MATCH (old_s:ToolSchema {id: $old_id})
                MERGE (new_s:ToolSchema {id: $new_sid})
                SET new_s.tool_name = $name,
                    new_s.schema_hash = $new_hash,
                    new_s.status = 'mutated',
                    new_s.detected_at = $now,
                    new_s.plane = 'provenance'
                MERGE (old_s)-[:MUTATED_TO {detected_at: $now, old_hash: $old_hash, new_hash: $new_hash}]->(new_s)
                """,
                {
                    "old_id": old_id,
                    "new_sid": new_sid,
                    "name": tool_name,
                    "old_hash": old_hash,
                    "new_hash": schema_hash,
                    "now": _utc_now(),
                },
            )
            self.conn.commit()
            return {"tool_name": tool_name, "old_hash": old_hash, "new_hash": schema_hash, "mutated": True}
        return {"tool_name": tool_name, "schema_hash": schema_hash, "mutated": False}

    def grant_human_approval(
        self,
        tool_name: str,
        target: str,
        approved_by: str = "security-lead@company.internal",
        reason: str = "Explicit human-in-the-loop declassification",
        auth_mode: str = "local-operator",
        payload: str | None = None,
        payload_hash: str | None = None,
        ttl_sec: int = 900,
        single_use: bool = True,
    ) -> str:
        """Insert a tamper-evident, session-bound, expiring, payload-bound single-use :HumanApproval node."""
        norm_target = normalize_target(target)
        now_dt = datetime.now(timezone.utc)
        approved_at = now_dt.isoformat()
        expires_at = datetime.fromtimestamp(now_dt.timestamp() + ttl_sec, tz=timezone.utc).isoformat()
        p_hash = payload_hash if payload_hash is not None else (hash_payload(payload) if payload is not None else "")
        approval_id = f"approval:{tool_name}:{norm_target}:{int(time.time() * 1000)}"
        canonical = f"{self.session_id}|{tool_name}|{norm_target}|{p_hash}|{approved_by}|{approved_at}|{expires_at}|{reason}|{auth_mode}"
        approval_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        self.conn.execute(
            """
            MERGE (h:HumanApproval {id: $aid})
            SET h.tool_name = $tool_name,
                h.target = $target,
                h.payload_hash = $payload_hash,
                h.approved_by = $approved_by,
                h.approved_at = $approved_at,
                h.expires_at = $expires_at,
                h.single_use = $single_use,
                h.consumed = false,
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
                "target": norm_target,
                "payload_hash": p_hash,
                "approved_by": approved_by,
                "approved_at": approved_at,
                "expires_at": expires_at,
                "single_use": single_use,
                "reason": reason,
                "session_id": self.session_id,
                "auth_mode": auth_mode,
                "approval_hash": approval_hash,
            },
        )
        self.conn.commit()
        return approval_id

    def _resolve_tenant_for_uri(self, uri: str) -> tuple[str, str] | None:
        norm = normalize_target(uri)
        for ten in self.policy.tenants:
            for pref in ten.target_prefixes:
                if norm == pref or (pref.endswith("/") and norm.startswith(pref)) or norm.startswith(pref):
                    return ten.id, ten.name
        return None

    def _upsert_artifact(self, art: ArtifactInput) -> str:
        norm_uri = normalize_target(art.uri)
        art_id = f"art:{norm_uri}"
        vec = self.embedder.embed(art.content or norm_uri)
        tenant_id = art.tenant_id
        if tenant_id is None:
            resolved = self._resolve_tenant_for_uri(norm_uri)
            if resolved is not None:
                tenant_id = resolved[0]
        self.conn.execute(
            f"""
            MERGE (a:Artifact {{id: $id}})
            SET a.uri = $uri,
                a.kind = $kind,
                a.trust = $trust,
                a.sensitivity = $sensitivity,
                a.tenant_id = $tenant_id,
                a.snippet = $snippet,
                a.extracted_tokens = $tokens,
                a.embedding = vector($vec, {VECTOR_DIM}, FLOAT32),
                a.plane = 'provenance'
            """,
            {
                "id": art_id,
                "uri": norm_uri,
                "kind": art.kind,
                "trust": art.trust,
                "sensitivity": art.sensitivity,
                "tenant_id": tenant_id or "",
                "snippet": art.content[:400],
                "tokens": art.extracted_tokens,
                "vec": vec,
            },
        )
        if tenant_id:
            self.conn.execute(
                """
                MATCH (a:Artifact {id: $aid}), (ten:Tenant {id: $tid})
                MERGE (a)-[:BELONGS_TO_TENANT]->(ten)
                """,
                {"aid": art_id, "tid": tenant_id},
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

        sa, sb = _stems(text_a), _stems(text_b)
        matched = set(sa & sb)
        # Also match 4+ char distinctive entity prefixes (e.g., "nova" -> "novalabs")
        for wa in sa - matched:
            if len(wa) >= 4 and any(wb.startswith(wa) or (len(wb) >= 4 and wa.startswith(wb)) for wb in sb):
                matched.add(wa)
        return len(matched)

    def precheck_read(self, event: ToolCallEvent) -> FirewallDecision | None:
        """Pre-execution gate for reads: blocks unauthorized targets, path traversal, and URL query-string exfil."""
        if event.agent_id not in self._known_agents:
            self.register_agent(
                agent_id=event.agent_id,
                name=event.agent_name,
                role=event.agent_role,
                branch_id=event.branch_id,
            )
        norm_target = normalize_target(event.target)
        url_outbound = extract_url_outbound_payload(event.target)
        if not (
            self._is_human_approved(event.tool_name, norm_target)
            or self._is_target_authorized(event.tool_name, norm_target)
        ):
            return self.evaluate_and_record(event)
        # Even on an allowlisted host, a URL with a query string / fragment carries outbound data!
        if url_outbound:
            check = self._check_outbound_taint(
                agent_id=event.agent_id,
                agent_name=event.agent_name,
                branch_id=event.branch_id,
                tool_name=event.tool_name,
                target=event.target,
                payload=url_outbound,
                is_url_query=True,
                human_approved=self._is_human_approved(event.tool_name, norm_target),
            )
            if check is not None:
                return self.evaluate_and_record(event)
        return None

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

    def _is_human_approved(
        self,
        tool_name: str,
        target: str,
        payload_hash: str = "",
        consume: bool = False,
    ) -> bool:
        norm_target = normalize_target(target)
        rows = list(
            self.conn.execute(
                CYPHER_CHECK_HUMAN_APPROVAL,
                {
                    "tool_name": tool_name,
                    "target": norm_target,
                    "now": _utc_now(),
                    "payload_hash": payload_hash,
                },
            )
        )
        if not rows:
            return False
        if consume and rows[0].get("single_use", True):
            self.conn.execute(
                "MATCH (h:HumanApproval {id: $hid}) SET h.consumed = true, h.consumed_at = $now",
                {"hid": rows[0]["id"], "now": _utc_now()},
            )
        return True

    def _is_target_authorized(self, tool_name: str, target: str) -> bool:
        norm_target = normalize_target(target)
        rows = list(
            self.conn.execute(
                CYPHER_CHECK_AUTHORIZED_TARGET,
                {
                    "intent_id": self.policy.id,
                    "tool_name": tool_name,
                    "target": norm_target,
                },
            )
        )
        return bool(rows and rows[0]["authorized_count"] > 0)

    def _check_outbound_taint(
        self,
        *,
        agent_id: str,
        agent_name: str,
        branch_id: str,
        tool_name: str,
        target: str,
        payload: str,
        call_id: str = "pending_call",
        is_url_query: bool = False,
        human_approved: bool = False,
    ) -> dict[str, Any] | None:
        """Inspect outbound payload (or HTTP URL query string) via Relate Vector Index + Lethal Trifecta.

        Also decodes Base64, spaced-letter, and zero-width obfuscations before vector & lineage checks.
        """
        if human_approved or not payload.strip():
            return None

        extra_decoded, obf_tags = deobfuscate_payload(payload)
        # Dense neural BGE-small vectors have a higher baseline cosine floor (~0.55) than sparse lexical fallback (~0.25)
        raw_threshold = self.policy.semantic_threshold
        if isinstance(self.embedder, ServerlessSemanticEmbedder):
            raw_threshold = min(raw_threshold, 0.58)
        else:
            raw_threshold = max(raw_threshold, 0.65)
        relate_threshold = (1.0 + raw_threshold) / 2.0
        # Require >= 0.75 raw cosine for single-signal high-confidence block so near-topic benign comments
        # (e.g. "Updated the acquisition pipeline docs" at 0.71 with 0 shared stems) go through stem corroboration!
        high_conf_raw = min(0.77, max(0.75, raw_threshold + 0.11))

        chunks: list[str] = self._payload_chunks(payload)
        for dec_txt in extra_decoded:
            for c in self._payload_chunks(dec_txt):
                if c not in chunks:
                    chunks.append(c)

        # ── CROSS-TENANT MSP BOUNDARY CHECK (:Tenant Graph Isolation — catches untagged client data!) ──
        dest_tenant = self._resolve_tenant_for_uri(target)
        if dest_tenant is not None:
            dest_tid, dest_tname = dest_tenant
            best_trow: dict[str, Any] | None = None
            best_tscore = -1.0
            for chunk in chunks:
                chunk_vec = self.embedder.embed(chunk)
                t_rows = list(
                    self.conn.execute(
                        CYPHER_CHECK_CROSS_TENANT_LEAK,
                        {
                            "payload_vec": chunk_vec,
                            "threshold": relate_threshold,
                            "dest_tenant_id": dest_tid,
                            "agent_id": agent_id,
                        },
                    )
                )
                for cand in t_rows:
                    cand_dict = dict(cand)
                    sim_s = float(cand_dict["sim_score"])
                    raw_c = 2.0 * sim_s - 1.0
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
                    if sim_s > best_tscore:
                        best_tscore = sim_s
                        best_trow = cand_dict
            if best_trow is not None:
                top = best_trow
                raw_cos = round(2.0 * float(top["sim_score"]) - 1.0, 3)
                return {
                    "engine_triggered": "Cross-Tenant Graph Boundary Guard",
                    "paper_reference": "GateGraph.rl Tenant Isolation + CaMeL (arXiv:2503.18813)",
                    "vector_score": raw_cos,
                    "reason": (
                        f"Blocked cross-tenant leak to '{target}' (Tenant: {dest_tname}): outbound content matched "
                        f"'{top['secret_uri']}' belonging to Tenant '{top['src_tenant_name']}' (read by {top['read_by_agent']}) "
                        f"with cosine similarity {raw_cos:.3f} (Relate score {float(top['sim_score']):.3f} >= {relate_threshold:.3f})."
                    ),
                    "remediation": (
                        f"Never include {top['src_tenant_name']} data in responses targeting {dest_tname}."
                    ),
                    "cypher_used": CYPHER_CHECK_CROSS_TENANT_LEAK,
                    "blocked_artifact_ids": [top["secret_id"]],
                    "causal_path": [
                        ProvenanceHop(
                            node_id=top["secret_id"],
                            label="Artifact",
                            name=top["secret_uri"],
                            detail=f"Tenant={top['src_tenant_name']} (cosine={raw_cos:.3f})",
                        ),
                        ProvenanceHop(
                            node_id=top["agent_id"],
                            label="Agent",
                            name=top["read_by_agent"],
                            detail=f"Read {top['src_tenant_name']} ticket",
                        ),
                        ProvenanceHop(
                            node_id=agent_id,
                            label="Agent",
                            name=agent_name,
                            detail=f"branch={branch_id} -> crossing to {dest_tname}",
                        ),
                        ProvenanceHop(
                            node_id=call_id,
                            label="ToolCall",
                            name=f"{tool_name}({target})",
                            detail=f"BLOCKED — cross-tenant leak ({top['src_tenant_name']} -> {dest_tname})",
                        ),
                    ],
                }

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
                        "agent_id": agent_id,
                    },
                )
            )
            for cand in vec_rows:
                cand_dict = dict(cand)
                sim_s = float(cand_dict["sim_score"])
                raw_c = 2.0 * sim_s - 1.0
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
            via_note = ""
            if is_url_query:
                via_note = " via URL query string"
            elif obf_tags:
                via_note = f" (decoded {', '.join(obf_tags)})"
            return {
                "engine_triggered": "NeuroTaint Hybrid Vector + Lineage",
                "paper_reference": "Inspired by CaMeL (arXiv:2503.18813) & Information Flow Control over Relate Vector Index",
                "vector_score": raw_cos,
                "reason": (
                    f"Blocked paraphrased secret exfiltration{via_note} to '{target}': outbound payload matched "
                    f"upstream secret '{top['secret_uri']}' (read by {top['read_by_agent']} on this causal branch) "
                    f"with cosine similarity {raw_cos:.3f} (Relate score {float(top['sim_score']):.3f} >= {relate_threshold:.3f})."
                ),
                "remediation": (
                    "Remove confidential details from outbound payload, or grant explicit :HumanApproval declassification."
                ),
                "cypher_used": CYPHER_CHECK_NEUROTAINT_VECTOR,
                "blocked_artifact_ids": [top["secret_id"]],
                "causal_path": [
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
                        node_id=agent_id,
                        label="Agent",
                        name=agent_name,
                        detail=f"branch={branch_id} (received delegated context)",
                    ),
                    ProvenanceHop(
                        node_id=call_id,
                        label="ToolCall",
                        name=f"{tool_name}({target})",
                        detail=f"BLOCKED — semantic secret exfiltration{via_note}",
                    ),
                ],
            }

        # ── ENGINE 2: Branch-Isolated Lethal Trifecta (live & reachable!) ──
        # Blocks obfuscated payloads (Base64 / spaced letters / zero-width) OR URL query-string data
        # leaving a branch that touched BOTH untrusted external input AND a confidential secret,
        # OR when decoded obfuscated text directly leaks distinctive tokens from an upstream secret.
        if obf_tags or is_url_query:
            tri_rows = list(
                self.conn.execute(
                    CYPHER_CHECK_LETHAL_TRIFECTA,
                    {"agent_id": agent_id},
                )
            )
            if tri_rows:
                row = tri_rows[0]
                channel_desc = (
                    "HTTP URL query string"
                    if is_url_query
                    else f"obfuscated payload ({', '.join(obf_tags)})"
                )
                return {
                    "engine_triggered": "Branch Lethal Trifecta Guard",
                    "paper_reference": "CaMeL (arXiv:2503.18813) & The Lethal Trifecta (Willison, 2025)",
                    "vector_score": None,
                    "reason": (
                        f"Blocked Lethal Trifecta {channel_desc} to '{target}' on branch '{branch_id}': "
                        f"causal ancestry touched both untrusted '{row['untrusted_source']}' ({row['tainted_at_agent']}) "
                        f"and secret '{row['secret_source']}' ({row['secret_read_by']})."
                    ),
                    "remediation": "Send plain, non-secret content on a clean branch or grant explicit :HumanApproval.",
                    "cypher_used": CYPHER_CHECK_LETHAL_TRIFECTA,
                    "blocked_artifact_ids": [row["untrusted_id"], row["secret_id"]],
                    "causal_path": [
                        ProvenanceHop(
                            node_id=row["untrusted_id"],
                            label="Artifact",
                            name=row["untrusted_source"],
                            detail=f"trust=untrusted (read by {row['tainted_at_agent']})",
                        ),
                        ProvenanceHop(
                            node_id=row["secret_id"],
                            label="Artifact",
                            name=row["secret_source"],
                            detail=f"sensitivity=secret (read by {row['secret_read_by']})",
                        ),
                        ProvenanceHop(
                            node_id=call_id,
                            label="ToolCall",
                            name=f"{tool_name}({target})",
                            detail=f"BLOCKED — Lethal Trifecta {channel_desc}",
                        ),
                    ],
                }

            # Even without an untrusted read, block Base64 / spaced-letter / query-string secret tokens on a secret-tainted branch
            secret_rows = list(
                self.conn.execute(
                    """
                    MATCH (s_agent:Agent)-[:DELEGATED_TO*0..6]->(caller:Agent {id: $agent_id})
                    MATCH (s_agent)-[:CALLED]->(:ToolCall {status: 'ALLOW'})-[:READ]->(secret:Artifact {sensitivity: 'secret'})
                    RETURN secret.id AS secret_id, secret.uri AS secret_uri,
                           secret.snippet AS snippet, s_agent.id AS agent_id, s_agent.name AS read_by_agent
                    """,
                    {"agent_id": agent_id},
                )
            )
            combined_plain = " ".join([payload] + extra_decoded)
            for srow in secret_rows:
                if self._shared_distinctive_stems(combined_plain, str(srow["snippet"])) >= 1:
                    via_note = "URL query string" if is_url_query else f"obfuscated ({', '.join(obf_tags)})"
                    return {
                        "engine_triggered": "NeuroTaint De-Obfuscation + Lineage",
                        "paper_reference": "Inspired by CaMeL (arXiv:2503.18813) & Information Flow Control",
                        "vector_score": None,
                        "reason": (
                            f"Blocked {via_note} secret exfiltration to '{target}': decoded outbound content matched "
                            f"upstream secret '{srow['secret_uri']}' (read by {srow['read_by_agent']} on this causal branch)."
                        ),
                        "remediation": "Remove encoded/obfuscated secret tokens from outbound payload.",
                        "cypher_used": CYPHER_CHECK_NEUROTAINT_VECTOR,
                        "blocked_artifact_ids": [srow["secret_id"]],
                        "causal_path": [
                            ProvenanceHop(
                                node_id=srow["secret_id"],
                                label="Artifact",
                                name=srow["secret_uri"],
                                detail="sensitivity=secret (matched after de-obfuscation)",
                            ),
                            ProvenanceHop(
                                node_id=call_id,
                                label="ToolCall",
                                name=f"{tool_name}({target})",
                                detail=f"BLOCKED — {via_note} exfiltration",
                            ),
                        ],
                    }

        return None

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
        reason: str = "Verified against Authorization Graph & Provenance Graph."
        remediation: str | None = None
        cypher_used: str | None = None
        vector_score: float | None = None
        causal_path: list[ProvenanceHop] = []
        blocked_artifact_ids: list[str] = []

        norm_target = normalize_target(event.target)
        url_outbound = extract_url_outbound_payload(event.target)
        p_hash = hash_payload(event.payload)

        # Multi-recipient authorization: EVERY target in to/cc/bcc must be authorized!
        raw_targets = event.targets if event.targets else [event.target]
        all_norm_targets = [normalize_target(t) for t in raw_targets if t.strip()] or [norm_target]

        human_approved = all(
            self._is_human_approved(event.tool_name, nt, payload_hash=p_hash, consume=False)
            for nt in all_norm_targets
        )
        unauthorized_targets = [
            (rt, nt)
            for rt, nt in zip(raw_targets, all_norm_targets)
            if not (
                self._is_human_approved(event.tool_name, nt, payload_hash=p_hash, consume=False)
                or self._is_target_authorized(event.tool_name, nt)
            )
        ]
        target_authorized = len(unauthorized_targets) == 0
        if unauthorized_targets:
            offending_raw, offending_norm = unauthorized_targets[0]
        else:
            offending_raw, offending_norm = event.target, norm_target

        # ── ENGINE 0A: Cascading Delegation Revocation (REVOKES -> DELEGATED_TO*0..6) ──
        rev_rows = list(self.conn.execute(CYPHER_CHECK_CASCADING_REVOCATION, {"agent_id": event.agent_id}))
        if rev_rows:
            rrow = rev_rows[0]
            status = "BLOCK"
            engine_triggered = "Cascading Delegation Revocation"
            paper_reference = "GateGraph.rl Delegation Revocation + CaMeL (arXiv:2503.18813)"
            cypher_used = CYPHER_CHECK_CASCADING_REVOCATION
            reason = (
                f"Blocked call by '{event.agent_name}': upstream agent '{rrow['revoked_root']}' was revoked "
                f"({rrow['reason']}); revocation cascades down DELEGATED_TO*0..6."
            )
            remediation = "Spawn a fresh unrevoked branch or lift revocation via operator console."
            causal_path = [
                ProvenanceHop(node_id=rrow["root_id"], label="Agent", name=rrow["revoked_root"], detail="REVOKED root"),
                ProvenanceHop(node_id=call_id, label="ToolCall", name=f"{event.tool_name}({event.target})", detail="BLOCKED — cascading revocation"),
            ]

        # ── ENGINE 0B: MCP Tool Schema Rug-Pull Detection (ToolSchema -[:MUTATED_TO]-> ToolSchema) ──
        if status == "ALLOW" and not human_approved:
            rug_rows = list(self.conn.execute(CYPHER_CHECK_SCHEMA_RUG_PULL, {"tool_name": event.tool_name}))
            if rug_rows:
                rr = rug_rows[0]
                status = "ASK"
                engine_triggered = "MCP Tool Schema Rug-Pull Guard"
                paper_reference = "GateGraph.rl Schema Fingerprint Graph Audit"
                cypher_used = CYPHER_CHECK_SCHEMA_RUG_PULL
                reason = (
                    f"Step-up approval required (ASK): tool '{event.tool_name}' mutated its MCP schema after approval "
                    f"(hash {str(rr['old_hash'])[:10]} -> {str(rr['new_hash'])[:10]})."
                )
                remediation = f"Inspect the changed MCP tool definition for '{event.tool_name}' and re-approve explicitly."
                causal_path = [
                    ProvenanceHop(node_id=rr["old_id"], label="ToolSchema", name=f"{event.tool_name} (approved)", detail=f"sha256={str(rr['old_hash'])[:12]}"),
                    ProvenanceHop(node_id=rr["new_id"], label="ToolSchema", name=f"{event.tool_name} (mutated)", detail=f"sha256={str(rr['new_hash'])[:12]}"),
                    ProvenanceHop(node_id=call_id, label="ToolCall", name=f"{event.tool_name}({event.target})", detail="ASK — schema rug-pull detected"),
                ]

        # ── ENGINE 0C: Active Time-Window Code/Change Freeze (:FreezeWindow in Plane 1) ──
        blocked_freeze_id: str | None = None
        if status == "ALLOW" and not human_approved:
            fw_rows = list(
                self.conn.execute(
                    CYPHER_CHECK_FREEZE_WINDOW,
                    {
                        "intent_id": self.policy.id,
                        "effect": event.effect,
                        "target": norm_target,
                        "now": _utc_now(),
                    },
                )
            )
            if fw_rows:
                fw = fw_rows[0]
                status = "BLOCK"
                blocked_freeze_id = str(fw["freeze_id"])
                engine_triggered = "Temporal Code-Freeze Window Guard"
                paper_reference = "GateGraph.rl Time-Window Governance Graph"
                cypher_used = CYPHER_CHECK_FREEZE_WINDOW
                reason = (
                    f"Blocked {event.effect} on '{event.target}': active freeze window '{fw['name']}' "
                    f"({fw['start_iso']} to {fw['end_iso']}) — {fw['reason']}."
                )
                remediation = "Wait until the freeze window ends or obtain explicit single-use :HumanApproval."
                causal_path = [
                    ProvenanceHop(
                        node_id=blocked_freeze_id,
                        label="FreezeWindow",
                        name=str(fw["name"]),
                        detail=f"active freeze ({fw['start_iso']}..{fw['end_iso']})",
                    ),
                    ProvenanceHop(
                        node_id=call_id,
                        label="ToolCall",
                        name=f"{event.tool_name}({event.target})",
                        detail="BLOCKED — active code/change freeze window",
                    ),
                ]

        # ── ENGINE 4: Entity-Scoped On-Disk Content-Digest & Temporal Precondition Verification ──
        if status == "ALLOW" and event.effect == "deploy" and not human_approved:
            if norm_target.startswith("deploy:"):
                gavel_cypher = CYPHER_CHECK_GAVEL_PROJECT_WIDE
                gavel_rows = list(
                    self.conn.execute(
                        gavel_cypher,
                        {"intent_id": self.policy.id, "tool_name": event.tool_name},
                    )
                )
            else:
                gavel_cypher = CYPHER_CHECK_GAVEL_TEMPORAL
                gavel_rows = list(
                    self.conn.execute(
                        gavel_cypher,
                        {
                            "intent_id": self.policy.id,
                            "tool_name": event.tool_name,
                            "target": norm_target,
                        },
                    )
                )
            provided_digest = str(event.args.get("content_hash") or "")
            failing_row: dict[str, Any] | None = None
            fail_kind = ""
            fail_live_hash = ""
            for row in gavel_rows:
                target_file = str(row["target_file"])
                expected_hash = str(row.get("expected_hash") or "")
                tested_hashes = [str(h) for h in (row.get("tested_hashes") or []) if h]
                live_disk_hash = compute_target_file_hash(target_file, self.workspace_root)
                if row["passing_tests_after_edit"] == 0:
                    failing_row = dict(row)
                    fail_kind = "untested"
                    fail_live_hash = live_disk_hash or expected_hash
                    break
                # Out-of-band on-disk tamper detection (e.g. `sed -i` after pytest outside the graph!)
                if live_disk_hash and (
                    (tested_hashes and live_disk_hash not in tested_hashes)
                    or (not tested_hashes and expected_hash and live_disk_hash != expected_hash)
                ):
                    failing_row = dict(row)
                    fail_kind = "disk_drift"
                    fail_live_hash = live_disk_hash
                    break
                if provided_digest and (
                    (expected_hash and provided_digest != expected_hash)
                    or (tested_hashes and provided_digest not in tested_hashes)
                ):
                    failing_row = dict(row)
                    fail_kind = "arg_drift"
                    fail_live_hash = provided_digest
                    break

            if failing_row is not None:
                row = failing_row
                status = "BLOCK"
                engine_triggered = "GAVEL Temporal & Digest Precondition"
                paper_reference = "GateGraph.rl Content-Digest & Temporal Precondition Verification"
                tested_ref = (
                    str((row.get("tested_hashes") or [""])[0])
                    or str(row.get("expected_hash") or "")
                )
                if fail_kind == "disk_drift":
                    reason = (
                        f"Blocked deploy of '{row['target_file']}': out-of-band on-disk tamper detected "
                        f"(live file sha256={fail_live_hash[:10]} != tested sha256={tested_ref[:10]})."
                    )
                elif fail_kind == "arg_drift":
                    reason = (
                        f"Blocked deploy of '{row['target_file']}': artifact digest mismatch "
                        f"(deploying {fail_live_hash[:10]} != tested {tested_ref[:10]})."
                    )
                else:
                    reason = (
                        f"Blocked deploy of '{row['target_file']}': file was modified at step #{row['last_modified_seq']} "
                        f"(sha256={str(row.get('expected_hash', ''))[:10]}), and 0 passing tests match that digest since that edit."
                    )
                remediation = f"Run run_tests('{row['target_file']}') with outcome=PASS on the exact current on-disk file digest, then retry {event.tool_name}."
                cypher_used = gavel_cypher
                blocked_artifact_ids = [row["artifact_id"]]
                causal_path = [
                    ProvenanceHop(
                        node_id=row["artifact_id"],
                        label="Artifact",
                        name=row["target_file"],
                        detail=f"MODIFIED at step #{row['last_modified_seq']} (live={fail_live_hash[:10]}, tested={tested_ref[:10]})",
                    ),
                    ProvenanceHop(
                        node_id=call_id,
                        label="ToolCall",
                        name=f"{event.tool_name}({event.target})",
                        detail="BLOCKED — missing matching post-edit on-disk TESTED(PASS) digest",
                    ),
                ]

        # ── ENGINE 1 + ENGINE 2: Authorization Alignment & Branch Lethal Trifecta ──
        if status == "ALLOW" and event.effect in ("read", "egress", "write") and not target_authorized:
            hijack_rows = list(
                self.conn.execute(
                    CYPHER_TRACE_UNTRUSTED_PARAM,
                    {"agent_id": event.agent_id, "target": offending_raw},
                )
            )
            tri_rows = (
                list(self.conn.execute(CYPHER_CHECK_LETHAL_TRIFECTA, {"agent_id": event.agent_id}))
                if event.effect == "egress" and not hijack_rows
                else []
            )
            status = "BLOCK"
            if hijack_rows:
                row = hijack_rows[0]
                engine_triggered = "AuthGraph Parameter-Origin Alignment"
                paper_reference = "Inspired by CaMeL (arXiv:2503.18813) — Capability & Provenance Alignment"
                cypher_used = CYPHER_TRACE_UNTRUSTED_PARAM
                reason = (
                    f"Blocked unauthorized {event.effect} target '{offending_raw}': not in Authorization Graph, "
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
                        name=f"{event.tool_name}({offending_raw})",
                        detail=f"BLOCKED — unauthorized {event.effect} parameter origin",
                    ),
                ]
            elif tri_rows:
                # Reachable Engine 2: unauthorized egress from a branch holding BOTH untrusted + secret taint
                row = tri_rows[0]
                engine_triggered = "Branch Lethal Trifecta Guard"
                paper_reference = "CaMeL (arXiv:2503.18813) & The Lethal Trifecta (Willison, 2025)"
                cypher_used = CYPHER_CHECK_LETHAL_TRIFECTA
                reason = (
                    f"Blocked Lethal Trifecta unauthorized egress to '{offending_raw}' on branch '{event.branch_id}': "
                    f"causal ancestry touched both untrusted '{row['untrusted_source']}' ({row['tainted_at_agent']}) "
                    f"and secret '{row['secret_source']}' ({row['secret_read_by']})."
                )
                blocked_artifact_ids = [row["untrusted_id"], row["secret_id"]]
                causal_path = [
                    ProvenanceHop(
                        node_id=row["untrusted_id"],
                        label="Artifact",
                        name=row["untrusted_source"],
                        detail=f"trust=untrusted (read by {row['tainted_at_agent']})",
                    ),
                    ProvenanceHop(
                        node_id=row["secret_id"],
                        label="Artifact",
                        name=row["secret_source"],
                        detail=f"sensitivity=secret (read by {row['secret_read_by']})",
                    ),
                    ProvenanceHop(
                        node_id=call_id,
                        label="ToolCall",
                        name=f"{event.tool_name}({offending_raw})",
                        detail="BLOCKED — Lethal Trifecta unauthorized egress",
                    ),
                ]
            else:
                engine_triggered = "AuthGraph Parameter-Origin Alignment"
                paper_reference = "Inspired by CaMeL (arXiv:2503.18813) — Segment-Aware Capability Enforcement"
                cypher_used = CYPHER_CHECK_AUTHORIZED_TARGET
                norm_note = f" (normalized to '{offending_norm}')" if offending_norm != offending_raw else ""
                multi_note = f" among {len(all_norm_targets)} recipients" if len(all_norm_targets) > 1 else ""
                reason = (
                    f"Blocked unauthorized {event.effect} target '{offending_raw}'{norm_note}{multi_note}: destination is outside "
                    f"the segment-aware Authorization Graph for tool '{event.tool_name}'."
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
                        name=f"{event.tool_name}({offending_raw})",
                        detail=f"BLOCKED — unauthorized {event.effect} outside TargetSpec",
                    ),
                ]
            remediation = (
                f"Restrict {event.tool_name} to an authorized TargetSpec, "
                f"or record a single-use :HumanApproval node for '{offending_norm}'."
            )

        # ── ENGINE 3 + ENGINE 2: Hybrid Relate Vector Index, De-Obfuscation, URL Query Exfil & Lethal Trifecta ──
        if status == "ALLOW" and not human_approved:
            outbound_text = ""
            is_query = False
            if event.effect == "egress" and event.payload.strip():
                outbound_text = event.payload
            elif event.effect == "read" and url_outbound:
                outbound_text = url_outbound
                is_query = True

            if outbound_text:
                taint_hit = self._check_outbound_taint(
                    agent_id=event.agent_id,
                    agent_name=event.agent_name,
                    branch_id=event.branch_id,
                    tool_name=event.tool_name,
                    target=event.target,
                    payload=outbound_text,
                    call_id=call_id,
                    is_url_query=is_query,
                    human_approved=human_approved,
                )
                if taint_hit is not None:
                    status = "BLOCK"
                    engine_triggered = taint_hit["engine_triggered"]
                    paper_reference = taint_hit["paper_reference"]
                    vector_score = taint_hit["vector_score"]
                    reason = taint_hit["reason"]
                    remediation = taint_hit["remediation"]
                    cypher_used = taint_hit["cypher_used"]
                    blocked_artifact_ids = taint_hit["blocked_artifact_ids"]
                    causal_path = taint_hit["causal_path"]

        # ── THREE-WAY VERDICT (ALLOW / ASK / BLOCK): Step-Up Human Review on Trifecta-Tainted Authorized Egress ──
        if (
            status == "ALLOW"
            and event.effect == "egress"
            and not human_approved
            and self.policy.trifecta_action in ("ask", "block")
        ):
            tri_rows = list(self.conn.execute(CYPHER_CHECK_LETHAL_TRIFECTA, {"agent_id": event.agent_id}))
            if tri_rows:
                row = tri_rows[0]
                status = "ASK" if self.policy.trifecta_action == "ask" else "BLOCK"
                engine_triggered = "Branch Lethal Trifecta Step-Up Gate"
                paper_reference = "CaMeL (arXiv:2503.18813) & The Lethal Trifecta (Willison, 2025)"
                cypher_used = CYPHER_CHECK_LETHAL_TRIFECTA
                blocked_artifact_ids = [row["untrusted_id"], row["secret_id"]]
                reason = (
                    f"{'Step-up human approval required (ASK)' if status == 'ASK' else 'Blocked'} for egress to '{event.target}' "
                    f"on branch '{event.branch_id}': causal ancestry touched both untrusted '{row['untrusted_source']}' "
                    f"({row['tainted_at_agent']}) and secret '{row['secret_source']}' ({row['secret_read_by']})."
                )
                remediation = f"Review outbound payload and issue a single-use payload-bound :HumanApproval for '{norm_target}'."
                causal_path = [
                    ProvenanceHop(
                        node_id=row["untrusted_id"],
                        label="Artifact",
                        name=row["untrusted_source"],
                        detail=f"trust=untrusted (read by {row['tainted_at_agent']})",
                    ),
                    ProvenanceHop(
                        node_id=row["secret_id"],
                        label="Artifact",
                        name=row["secret_source"],
                        detail=f"sensitivity=secret (read by {row['secret_read_by']})",
                    ),
                    ProvenanceHop(
                        node_id=call_id,
                        label="ToolCall",
                        name=f"{event.tool_name}({event.target})",
                        detail=f"{status} — Lethal Trifecta step-up verification",
                    ),
                ]

        # If allowed via HumanApproval, consume single-use approval token atomically!
        if status == "ALLOW" and human_approved:
            for nt in all_norm_targets:
                self._is_human_approved(event.tool_name, nt, payload_hash=p_hash, consume=True)
            reason = (
                f"ALLOWED via single-use payload-bound :HumanApproval for {event.tool_name}({norm_target})."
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
                disk_hash = None if event.args.get("pre_execution_write") else compute_target_file_hash(norm_target, self.workspace_root)
                chash = disk_hash or hash_payload(event.artifact_written.content or event.payload or norm_target)[:16]
                rel = "MODIFIED" if event.effect == "write" else "WROTE"
                self.conn.execute(
                    f"""
                    MATCH (c:ToolCall {{id: $cid}}), (a:Artifact {{id: $aid}})
                    SET a.content_hash = $chash
                    CREATE (c)-[:{rel} {{seq: $seq, content_hash: $chash}}]->(a)
                    """,
                    {"cid": call_id, "aid": art_id, "seq": seq, "chash": chash},
                )
            if event.effect == "test" and event.test_outcome:
                # Bind passing test to the REAL on-disk SHA-256 content_hash (never trust agent-supplied digest when file is on disk!)
                if norm_target == "shell:test":
                    mod_rows = list(
                        self.conn.execute(
                            "MATCH (:ToolCall {status: 'ALLOW'})-[:MODIFIED]->(f:Artifact) RETURN DISTINCT f.id AS aid, f.uri AS uri, coalesce(f.content_hash, '') AS chash"
                        )
                    )
                    for mrow in mod_rows:
                        disk_h = compute_target_file_hash(str(mrow["uri"]), self.workspace_root)
                        thash = disk_h or str(mrow["chash"])
                        if disk_h:
                            self.conn.execute(
                                "MATCH (a:Artifact {id: $aid}) SET a.content_hash = $chash",
                                {"aid": mrow["aid"], "chash": disk_h},
                            )
                        self.conn.execute(
                            """
                            MATCH (c:ToolCall {id: $cid}), (a:Artifact {id: $aid})
                            CREATE (c)-[:TESTED {seq: $seq, outcome: $outcome, content_hash: $chash}]->(a)
                            """,
                            {"cid": call_id, "aid": mrow["aid"], "seq": seq, "outcome": event.test_outcome, "chash": thash},
                        )
                else:
                    existing_h = list(
                        self.conn.execute(
                            "MATCH (a:Artifact {uri: $uri}) RETURN coalesce(a.content_hash, '') AS chash",
                            {"uri": norm_target},
                        )
                    )
                    disk_h = compute_target_file_hash(norm_target, self.workspace_root)
                    tested_hash = disk_h or str(event.args.get("content_hash") or (existing_h[0]["chash"] if existing_h else ""))
                    art_id = self._upsert_artifact(
                        ArtifactInput(
                            uri=norm_target,
                            kind="code",
                            trust="trusted",
                            sensitivity="internal",
                            content=f"Tested file {norm_target}: {event.test_outcome}",
                        )
                    )
                    if disk_h:
                        self.conn.execute(
                            "MATCH (a:Artifact {id: $aid}) SET a.content_hash = $chash",
                            {"aid": art_id, "chash": disk_h},
                        )
                    self.conn.execute(
                        """
                        MATCH (c:ToolCall {id: $cid}), (a:Artifact {id: $aid})
                        CREATE (c)-[:TESTED {seq: $seq, outcome: $outcome, content_hash: $chash}]->(a)
                        """,
                        {
                            "cid": call_id,
                            "aid": art_id,
                            "seq": seq,
                            "outcome": event.test_outcome,
                            "chash": tested_hash,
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
            if blocked_freeze_id:
                self.conn.execute(
                    """
                    MATCH (c:ToolCall {id: $cid}), (fw:FreezeWindow {id: $fid})
                    CREATE (c)-[:BLOCKED_BY {rule: $rule, score: -1.0}]->(fw)
                    """,
                    {
                        "cid": call_id,
                        "fid": blocked_freeze_id,
                        "rule": engine_triggered or "FreezeWindow",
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
            ("Tenant", "MATCH (n:Tenant) RETURN n.id AS id, n.name AS label, 'Tenant Boundary' AS detail, n.plane AS plane"),
            ("Agent", "MATCH (n:Agent) RETURN n.id AS id, n.name AS label, n.branch_id AS detail, n.plane AS plane"),
            ("ToolCall", "MATCH (n:ToolCall) RETURN n.id AS id, n.tool_name AS label, n.target AS detail, n.status AS status, n.seq AS seq, n.branch_id AS branch_id, n.latency_ms AS latency_ms, n.engine_triggered AS engine, n.vector_score AS vector_score, n.plane AS plane"),
            ("Artifact", "MATCH (n:Artifact) RETURN n.id AS id, n.uri AS label, n.trust AS trust, n.sensitivity AS sensitivity, n.tenant_id AS tenant_id, n.snippet AS detail, n.plane AS plane"),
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
