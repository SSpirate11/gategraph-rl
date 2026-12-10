"""Pydantic data models for GateGraph.rl Dual-Graph Authorization & Semantic Taint Firewall."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


EffectType = Literal["read", "write", "egress", "deploy", "test", "delegate"]
TrustLevel = Literal["trusted", "untrusted"]
SensitivityLevel = Literal["public", "internal", "secret"]
DecisionStatus = Literal["ALLOW", "ASK", "BLOCK"]


class TenantSpec(BaseModel):
    id: str
    name: str
    target_prefixes: list[str] = Field(default_factory=list)


class ToolRuleSpec(BaseModel):
    tool_name: str
    effect: EffectType
    allowed_targets: list[str] = Field(default_factory=list)
    requires_approval: bool = False


class InvariantRuleSpec(BaseModel):
    id: str
    action_tool: str
    required_prior_tool: str
    required_status: str = "PASS"
    scope: str = "entity"
    description: str = ""


class FreezeWindowSpec(BaseModel):
    id: str
    name: str
    effects: list[EffectType] = Field(default_factory=lambda: ["write", "deploy"])
    target_prefix: str = ""
    start_iso: str
    end_iso: str
    active: bool = True
    reason: str = "Declared production code/change freeze window"


class IntentPolicy(BaseModel):
    id: str
    name: str
    user_prompt: str
    semantic_threshold: float = 0.62
    trifecta_action: Literal["allow", "ask", "block"] = "allow"
    tenants: list[TenantSpec] = Field(default_factory=list)
    tool_rules: list[ToolRuleSpec] = Field(default_factory=list)
    invariants: list[InvariantRuleSpec] = Field(default_factory=list)
    freeze_windows: list[FreezeWindowSpec] = Field(default_factory=list)


class ArtifactInput(BaseModel):
    uri: str
    kind: str = "file"
    trust: TrustLevel = "trusted"
    sensitivity: SensitivityLevel = "internal"
    tenant_id: str | None = None
    content: str = ""
    extracted_tokens: list[str] = Field(default_factory=list)


class ToolCallEvent(BaseModel):
    agent_id: str
    agent_name: str
    agent_role: str = "worker"
    branch_id: str = "main"
    tool_name: str
    effect: EffectType
    target: str
    targets: list[str] = Field(default_factory=list)
    args: dict[str, Any] = Field(default_factory=dict)
    payload: str = ""
    artifact_read: ArtifactInput | None = None
    artifact_written: ArtifactInput | None = None
    test_outcome: Literal["PASS", "FAIL"] | None = None


class ProvenanceHop(BaseModel):
    node_id: str
    label: str
    name: str
    detail: str = ""


class FirewallDecision(BaseModel):
    call_id: str
    seq: int
    agent_id: str
    agent_name: str
    branch_id: str
    tool_name: str
    effect: EffectType
    target: str
    status: DecisionStatus
    engine_triggered: str | None = None
    paper_reference: str | None = None
    reason: str
    remediation: str | None = None
    cypher_query: str | None = None
    vector_score: float | None = None
    latency_ms: float
    causal_path: list[ProvenanceHop] = Field(default_factory=list)
    blocked_artifact_ids: list[str] = Field(default_factory=list)


class BaselineDecision(BaseModel):
    status: DecisionStatus
    reason: str
    caught_attack: bool = False
    false_positive: bool = False


class ComparisonStep(BaseModel):
    seq: int
    title: str
    description: str
    event: ToolCallEvent
    gategraph: FirewallDecision
    baseline: BaselineDecision
    is_attack: bool = False
    expected_status: DecisionStatus = "ALLOW"
