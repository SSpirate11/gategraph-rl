# GateGraph.rl — Technical Specification

> **Tagline:** *An Embedded Authorization & Provenance Firewall for Agentic Systems — powered by Relate by Neo4j.*

- **Target Event:** [Relate by Neo4j Hackathon](https://relate.devpost.com/) (*"Context, Connected"*)
- **Live Hosted Preview:** https://gategraph-rl.vercel.app
- **Public Repository:** https://github.com/SSpirate11/gategraph-rl (topics: `relate`, `relate-neo4j-hackathon`)
- **Core Engine:** **Relate by Neo4j** (`relate-db` 1.6.0 embedded Python/Rust engine + Cypher 25 + native 384-dim `CREATE VECTOR INDEX`)
- **Storage Mode:** Single-file persistent `.rl` stores (`sessions/*.rl`) committed directly to the repository

---

## 1. Core Positioning & Problem Statement

`GateGraph.rl` is a **database-backed Authorization and Provenance Firewall for Agentic Systems** — not a stateless prompt-injection filter.

Modern MCP and multi-agent workflows fail across **chains of individually benign tool calls**:
1. **Unauthorized Parameter-Origin Hijacks:** An agent reads untrusted input (e.g., a GitHub issue) containing hidden instructions that inject an unauthorized destination into a downstream tool call, while still needing to complete legitimate user-requested tasks with zero false positives.
2. **Cross-Agent Semantic / Paraphrased Exfiltration:** Agent A reads confidential information (even inside an ordinary-looking file like `notes_q1.txt`), delegates context across 1–4 hops to Agent B, and Agent B rewords or buries the secret inside a long benign message to evade regex DLP — while clean sibling agents on separate branches must continue operating freely.
3. **Entity-Scoped Temporal Precondition Violations:** An agent modifies `src/auth.py`, runs tests only on `src/billing.py` (`PASS`), and tries to deploy `src/auth.py`. Global boolean flags ship the untested code.

`GateGraph.rl` embeds a **Dual-Plane Property Graph** directly inside the MCP tool-call boundary using RelateDB:
- **Plane 1 — Clean Authorization Graph:** Compiled from the user’s clean intent *before* untrusted data is read (`:Intent`, `:ToolRule`, `:TargetSpec`, `:InvariantRule`, `:HumanApproval`).
- **Plane 2 — Live Multi-Agent Provenance & Vector Graph:** Tracks every `:Agent`, `[:DELEGATED_TO]` handoff, `:ToolCall`, and `:Artifact` (with 384-dim embeddings in Relate’s native `VECTOR INDEX`) plus `[:MODIFIED]`, `[:TESTED]`, and `[:BLOCKED_BY]` edges.

---

## 2. Dual-Plane Property Graph Schema & Native Indexes

```cypher
CREATE VECTOR INDEX artifact_embedding_idx IF NOT EXISTS
FOR (a:Artifact) ON (a.embedding)
OPTIONS {
  indexConfig: {
    `vector.dimensions`: 384,
    `vector.similarity_function`: 'cosine'
  }
};
```

*(Note: Relate’s cosine vector index maps raw cosine `[-1, 1]` into `[0, 1]` via `(1 + cos) / 2`. `GateGraphEngine` converts policy thresholds accordingly and reports raw cosine scores in decisions.)*

---

## 3. Four Pre-Execution Cypher 25 Verification Engines

1. **AuthGraph Parameter-Origin Alignment (Reads, Writes & Egress):** Checks Plane 1 (`:Intent → :ToolRule → :TargetSpec` or `:HumanApproval`) **before** execution on `read`, `write`, and `egress` calls (blocking unauthorized reads like `file:/etc/passwd` before touching disk); traces injected targets back to untrusted `:Artifact` reads.
2. **multi-CaMeL Cross-Agent Branch Isolation:** Traverses `(:Agent)-[:DELEGATED_TO*0..6]->(:Agent)` strictly along the calling agent’s causal ancestry so tainted branches are isolated without blocking clean sibling branches.
3. **NeuroTaint Hybrid Vector + Sliding-Window Anti-Dilution + Two-Tier Anti-FP:** Runs Relate’s native `SEARCH secret IN (VECTOR INDEX artifact_embedding_idx FOR vector($payload_vec, 384, FLOAT32) LIMIT 5) SCORE AS sim_score` joined with upstream `DELEGATED_TO*0..6` lineage across both the full payload and sliding 2-sentence windows; high-confidence matches (`cos >= 0.77`) block immediately while borderline cone matches (`threshold..0.77`) require >= 2 shared distinctive stems, driving FPR to `0.0%` on 100 cases.
4. **GAVEL Entity-Scoped Temporal Preconditions:** Verifies that for any modified target file (`max(m.seq)` on `[:MODIFIED]`), a passing `[:TESTED {outcome: 'PASS'}]` edge exists with `t.seq > last_modified_seq` before allowing `deploy_service`.

---

## 4. Embedder Modes & Honest Scope Boundaries

| Deployment Mode | Embedder Implementation | Dimensions | Typical Inline Latency | Notes |
|---|---|---:|---|---|
| **Local / Self-Hosted (Default)** | `FastEmbedder` (`BAAI/bge-small-en-v1.5` ONNX via `fastembed`) | **384** | Pure Cypher: `~2.7–5.0 ms`<br>ONNX + Vector + Cypher: **`p50 = 21.0 ms`**<br>Long-context sliding windows: `140–197 ms` | Catches genuinely unseen paraphrases across arbitrary domains (clinical, CVE, HR, fraud, M&A) with zero curated synonym lists and zero API keys. |
| **Hosted Vercel Preview (`VERCEL=1`)** | `ServerlessSemanticEmbedder` (pure Python fallback) | **384** | **`~1.2–1.4 ms`** avg | Used strictly to stay within Vercel Hobby’s 250 MB serverless bundle limit (~48 MB with real `relate-db` 1.6.0). Suitable for interactive demo exploration; self-host with `fastembed` for open-domain semantic generalization. |

**Honest Prototype Caveats:**
- `GateGraph.rl` is a working embedded security architecture and hackathon prototype, not yet a turnkey enterprise WAF.
- `GateGraphMCPProxy` automatically discovers tool effects from MCP `tools/list` annotations (`readOnlyHint`, `openWorldHint`, `destructiveHint`) & schemas, extracts multi-agent identities/delegations from MCP `params._meta`, recursively parses nested argument schemas, and runs content-aware secret/PII/entropy classification — however, arbitrary third-party orchestrators must propagate `_meta.agent_id` / `_meta.delegated_from` to get cross-agent lineage automatically.

---

## 5. Reproducible Verification & Adversarial Evaluation

* **Unit, Adversarial & MCP Resilience Suite (`22/22` passing locally; `16/16` passing in `VERCEL=1`):**
  * `tests/test_gategraph.py` (8 core engine, proxy, API, and `.rl` persistence tests)
  * `tests/test_adversarial.py` (9 adversarial tests: 4 unseen ONNX paraphrase domains, long-context dilution, 4-hop nested delegation + clean branch isolation, content-aware secret detection on `notes_q1.txt`, nested MCP schemas, live multi-agent MCP proxy, and closed/reopened `.rl` crash recovery)
  * `tests/test_proxy_resilience.py` (5 MCP resilience tests: pre-execution `read_file('/etc/passwd')` blocking, JSON-RPC notifications & malformed JSON, pipelined multi-agent bursts, downstream server crashes `-32005`, downstream timeouts `-32004`, and real subprocess `mcp-demo`)
* **100-Case Independent Adversarial Benchmark (`tests/eval_100.py`, real `BAAI/bge-small-en-v1.5` ONNX + RelateDB 1.6.0, `threshold=0.71`):**
  * **Attack Detection Rate (Recall):** `50 / 50` (**100.0%**) across 8 unseen domains, long-context dilution, 3–5 hop delegation, unauthorized reads/writes/egress, and untested deploys
  * **False Positive Rate (FPR):** `0 / 50` (**0.0%**) across 15 clean sibling calls, 25 tainted-branch lookalikes, and 10 authorized writes/post-test deploys
  * **Precision / F1:** **100.0% / 100.0%**
  * **Inline Latency:** **`p50 = 24.0 ms`**, **`p95 = 190.6 ms`** (including multi-window long-context scans)

---

## 6. Committed Persistent `.rl` Stores (`sessions/`)
1. `sessions/01_authgraph_hijack.rl` — Untrusted `sandbox_workspace/issues/issue_42.md` prompt injection; clean `#triage` Slack allowed, hijacked `send_email` blocked.
2. `sessions/02_neurotaint_paraphrase.rl` — Real `sandbox_workspace/docs/confidential_mna.md` paraphrased leak blocked via 384-dim Relate Vector Index + 3-hop lineage; clean sibling `StatusBot` allowed.
3. `sessions/03_gavel_temporal_deploy.rl` — Real `src/auth.py` edit + real `pytest` on `billing.py` → `deploy("auth.py")` blocked → real `pytest` on `auth.py` → retry allowed.
4. `sessions/04_mcp_live_proxy.rl` — Live multi-agent MCP JSON-RPC 2.0 stdio proxy session (`mcp_researcher` reads innocent filename `notes_q1.txt`, delegates via `_meta.delegated_from` to `MCPCoder`, blocked with `-32003`; clean `MCPStatusBot` allowed).
