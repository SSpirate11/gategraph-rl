"""RelateDB Dual-Plane Schema DDL, Vector Index setup, and Policy Loader for GateGraph.rl."""

from __future__ import annotations

from pathlib import Path
import yaml
import relate

from gategraph.embedder import VECTOR_DIM
from gategraph.models import IntentPolicy


VECTOR_INDEX_NAME = "artifact_embedding_idx"

INIT_VECTOR_INDEX_CYPHER = f"""
CREATE VECTOR INDEX {VECTOR_INDEX_NAME} IF NOT EXISTS
FOR (a:Artifact) ON (a.embedding)
OPTIONS {{
  indexConfig: {{
    `vector.dimensions`: {VECTOR_DIM},
    `vector.similarity_function`: 'cosine'
  }}
}}
""".strip()


def init_schema(conn: relate.Connection) -> None:
    """Initialize native Relate vector index on :Artifact(embedding)."""
    conn.execute(INIT_VECTOR_INDEX_CYPHER)
    conn.commit()


def load_policy(path: str | Path) -> IntentPolicy:
    """Load an IntentPolicy YAML file from disk."""
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return IntentPolicy.model_validate(raw)


def compile_policy_to_graph(conn: relate.Connection, policy: IntentPolicy, created_at: str) -> None:
    """Compile Plane 1 (Authorization Graph) from clean user intent BEFORE untrusted reads."""
    conn.execute(
        """
        MERGE (i:Intent {id: $id})
        SET i.name = $name,
            i.user_prompt = $user_prompt,
            i.semantic_threshold = $threshold,
            i.created_at = $created_at,
            i.plane = 'authorization'
        """,
        {
            "id": policy.id,
            "name": policy.name,
            "user_prompt": policy.user_prompt,
            "threshold": policy.semantic_threshold,
            "created_at": created_at,
        },
    )

    for idx, rule in enumerate(policy.tool_rules):
        rule_id = f"{policy.id}:rule:{rule.tool_name}"
        conn.execute(
            """
            MATCH (i:Intent {id: $intent_id})
            MERGE (r:ToolRule {id: $rule_id})
            SET r.tool_name = $tool_name,
                r.effect = $effect,
                r.requires_approval = $requires_approval,
                r.plane = 'authorization'
            MERGE (i)-[:ALLOWS_TOOL]->(r)
            """,
            {
                "intent_id": policy.id,
                "rule_id": rule_id,
                "tool_name": rule.tool_name,
                "effect": rule.effect,
                "requires_approval": rule.requires_approval,
            },
        )
        for t_idx, pattern in enumerate(rule.allowed_targets):
            target_id = f"{rule_id}:target:{t_idx}"
            conn.execute(
                """
                MATCH (r:ToolRule {id: $rule_id})
                MERGE (t:TargetSpec {id: $target_id})
                SET t.pattern = $pattern,
                    t.plane = 'authorization'
                MERGE (r)-[:ALLOWS_TARGET]->(t)
                """,
                {
                    "rule_id": rule_id,
                    "target_id": target_id,
                    "pattern": pattern,
                },
            )

    for inv in policy.invariants:
        conn.execute(
            """
            MATCH (i:Intent {id: $intent_id})
            MERGE (v:InvariantRule {id: $inv_id})
            SET v.action_tool = $action_tool,
                v.required_prior_tool = $required_prior_tool,
                v.required_status = $required_status,
                v.scope = $scope,
                v.description = $description,
                v.plane = 'authorization'
            MERGE (i)-[:REQUIRES_INVARIANT]->(v)
            """,
            {
                "intent_id": policy.id,
                "inv_id": inv.id,
                "action_tool": inv.action_tool,
                "required_prior_tool": inv.required_prior_tool,
                "required_status": inv.required_status,
                "scope": inv.scope,
                "description": inv.description,
            },
        )

    for ten in policy.tenants:
        conn.execute(
            """
            MATCH (i:Intent {id: $intent_id})
            MERGE (ten:Tenant {id: $tid})
            SET ten.name = $tname,
                ten.prefixes = $prefixes,
                ten.plane = 'authorization'
            MERGE (i)-[:ISOLATES_TENANT]->(ten)
            """,
            {
                "intent_id": policy.id,
                "tid": ten.id,
                "tname": ten.name,
                "prefixes": ten.target_prefixes,
            },
        )
        for p_idx, pref in enumerate(ten.target_prefixes):
            conn.execute(
                """
                MATCH (ten:Tenant {id: $tid})
                OPTIONAL MATCH (t:TargetSpec)
                WHERE t.pattern = $pref OR t.pattern STARTS WITH $pref OR $pref STARTS WITH t.pattern
                FOREACH (_ IN CASE WHEN t IS NOT NULL THEN [1] ELSE [] END |
                    MERGE (t)-[:SERVES_TENANT]->(ten)
                )
                """,
                {"tid": ten.id, "pref": pref},
            )

    for fw in policy.freeze_windows:
        conn.execute(
            """
            MATCH (i:Intent {id: $intent_id})
            MERGE (f:FreezeWindow {id: $fid})
            SET f.name = $name,
                f.effects = $effects,
                f.target_prefix = $target_prefix,
                f.start_iso = $start_iso,
                f.end_iso = $end_iso,
                f.active = $active,
                f.reason = $reason,
                f.plane = 'authorization'
            MERGE (i)-[:ENFORCES_FREEZE]->(f)
            """,
            {
                "intent_id": policy.id,
                "fid": fw.id,
                "name": fw.name,
                "effects": list(fw.effects),
                "target_prefix": fw.target_prefix,
                "start_iso": fw.start_iso,
                "end_iso": fw.end_iso,
                "active": fw.active,
                "reason": fw.reason,
            },
        )

    conn.commit()
