# GateGraph.rl
An embedded **Authorization & Provenance Firewall for Agentic Systems** powered by Relate by Neo4j.

> **Live Interactive Studio:** https://gategraph-rl.vercel.app  
> **Hackathon:** [Relate by Neo4j Hackathon](https://relate.devpost.com/) (*"Context, Connected"*) · Topics: `relate`, `relate-neo4j-hackathon`

![GateGraph.rl Studio — Multi-Agent Paraphrased Leak Blocked via Relate Vector Index & 3-Hop Lineage](docs/ui_preview.png)

### Verified Relate Highlights
* **Real `relate-db 1.6.0`** running in-process locally **and live on Vercel** — zero external server, zero Docker, zero API keys.
* **Dual-Plane Graph + Native 384-dim `CREATE VECTOR INDEX` & `SEARCH`** in one `.rl` store (multi-hop `DELEGATED_TO*0..6`, temporal `MODIFIED` vs `TESTED`, and sliding-window anti-dilution semantic matching).
* **4 Committed Persistent `.rl` Stores** in `sessions/` (including a live multi-agent MCP proxy session) + **17/17 passing tests** + reproducible **20-case ONNX adversarial evaluation**.

---

## Use case
`GateGraph.rl` is a database-backed authorization and information-flow layer that understands **what an agent was allowed to do, what data it consumed, how that data moved across subagents, and whether its next tool call is safe before execution**.

AI agents fail across **chains of individually normal tool calls** where stateless guardrails and regex filters are blind:
1. **Unauthorized Target / Parameter Hijacks:** An agent reads a public GitHub issue (`sandbox_workspace/issues/issue_42.md`) hiding an instruction to email `.env` secrets. The user’s clean `#triage` Slack summary still succeeds (0 false positives), while the hijacked `send_email` is blocked pre-execution and traced straight back to Issue #42.
2. **Cross-Agent Paraphrased & Diluted Leaks:** One branch (`Researcher → Coder`) reads confidential data (even inside an innocent filename like `notes_q1.txt` or `confidential_mna.md`) and rewords or buries it inside long benign text to dodge regex DLP — while an independent clean `StatusBot` branch posts routine CI status freely.
3. **Untested Production Deploys:** A DevOps agent modifies `sandbox_workspace/src/auth.py`, runs real `pytest` only on `billing.py` (`PASS`), and attempts to deploy `auth.py`. A global boolean (`tests_passed = True`) ships the bug; Relate’s temporal graph blocks until post-edit `auth.py` tests actually pass.

**Which relationships matter:**
* `(:Intent)-[:ALLOWS_TOOL]->(:ToolRule)-[:ALLOWS_TARGET]->(:TargetSpec)` — Plane 1 clean user authorization compiled *before* untrusted reads.
* `(:Agent)-[:DELEGATED_TO*0..6]->(:Agent)-[:CALLED]->(:ToolCall)-[:READ]->(:Artifact)` — Plane 2 branch-isolated cross-agent lineage.
* `VECTOR INDEX artifact_embedding_idx` (384-dim cosine) joined with upstream `READ` — semantic taint across paraphrases and long-context dilution windows.
* `(:ToolCall)-[:MODIFIED {seq}]->(:Artifact)` vs. `(:ToolCall)-[:TESTED {seq, outcome:'PASS'}]->(:Artifact)` — per-file temporal preconditions.
* `(:ToolCall {status:'BLOCK'})-[:BLOCKED_BY]->(:Artifact)` — auditable forensic proof persisted inside the `.rl` file.

---

## How it uses Relate
* **Mode:** `single file` (persistent `.rl` store per session)
* **Why this mode:**
  * **Inline hot-path execution without database infrastructure:** Runs in-process inside the MCP proxy (`~2.7–5.0 ms` for pure Cypher checks; `p50 = 21.0 ms` including local 384-dim `BAAI/bge-small-en-v1.5` ONNX inference + Relate vector `SEARCH` + multi-hop Cypher).
  * **Hybrid Cypher 25 + Native 384-dim Vector Search in one file:** Graph lineage and vector similarity execute together in one query — no separate vector DB.
  * **Portable audit artifact:** Every session persists to a single `.rl` file that survives process restarts, can be committed to Git, audited via Cypher, or served over MCP via `relate serve`.
* **What the graph models:**
  * **Plane 1 (Authorization):** `:Intent`, `:ToolRule`, `:TargetSpec`, `:InvariantRule`, `:HumanApproval`.
  * **Plane 2 (Provenance & Vectors):** `:Session`, `:Agent`, `:ToolCall`, `:Artifact` (`trust`, `sensitivity`, `extracted_tokens`, `embedding: VECTOR[384]`).

---

## Setup and run

### Prerequisites
* Python 3.11+ (tested on Python 3.12.3)
* Zero Docker, zero cloud database, zero API keys required.

### Install
```bash
git clone https://github.com/SSpirate11/gategraph-rl.git
cd gategraph-rl
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
# Recommended for open-domain neural paraphrase detection (BAAI/bge-small-en-v1.5, 384-dim ONNX):
.venv/bin/pip install fastembed
```

> **Embedder Transparency Note:** Locally (with `fastembed` installed), `GateGraph.rl` uses real **`BAAI/bge-small-en-v1.5` 384-dim ONNX** neural embeddings to catch arbitrary unseen paraphrases across domains. On the hosted Vercel Hobby preview (`https://gategraph-rl.vercel.app`), `VERCEL=1` automatically switches to a slim zero-dependency 384-dim fallback (`ServerlessSemanticEmbedder`) strictly to stay within Vercel’s 250 MB serverless bundle limit (~48 MB with real `relate-db` 1.6.0).

### 1. Launch the Interactive Studio (First Result in <10 Seconds)
```bash
.venv/bin/python -m gategraph.cli demo
```
Open **http://127.0.0.1:8088** (or explore the hosted preview at **https://gategraph-rl.vercel.app**) to step through all 3 real scenarios, inspect causal proofs, test live paraphrases in the **Live Sandbox**, grant live **`:HumanApproval`** tokens, and query the `.rl` files directly in the **Cypher 25 Console**.

### 2. Inspect Committed `.rl` Stores via CLI
```bash
.venv/bin/python -m gategraph.cli audit sessions/01_authgraph_hijack.rl
.venv/bin/python -m gategraph.cli audit sessions/02_neurotaint_paraphrase.rl
.venv/bin/python -m gategraph.cli audit sessions/03_gavel_temporal_deploy.rl
.venv/bin/python -m gategraph.cli audit sessions/04_mcp_live_proxy.rl
```

### 3. Wrap Any MCP Stdio Server (Dynamic Schema Discovery & `_meta` Provenance)
`gategraph proxy` automatically discovers tool effects from downstream MCP `tools/list` annotations (`readOnlyHint`, `openWorldHint`, `destructiveHint`) & schemas, extracts multi-agent identities and `DELEGATED_TO` edges from MCP `params._meta`, recursively scans nested argument schemas, and runs content-aware secret/PII/entropy classification (catching secrets even inside innocent filenames like `notes_q1.txt`).

```bash
.venv/bin/python -m gategraph.cli proxy \
  --policy policies/mna_multiagent_policy.yaml \
  --db sessions/my_live_mcp.rl \
  -- .venv/bin/python -m gategraph.demo_mcp_server
```

Drop into **Claude Desktop** (`claude_desktop_config.json`) or **Cursor** (`.cursor/mcp.json`):
```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "/path/to/gategraph-rl/.venv/bin/python",
      "args": [
        "-m", "gategraph.cli", "proxy",
        "--policy", "/path/to/gategraph-rl/policies/triage_policy.yaml",
        "--db", "/path/to/gategraph-rl/sessions/live_session.rl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/workspace"
      ]
    }
  }
}
```

### 4. Run Full Test Suite (17 Tests) & 20-Case Adversarial ONNX Benchmark
```bash
.venv/bin/pytest -v
PYTHONPATH=. .venv/bin/python tests/eval_report.py
```

---

## Reproducible Adversarial Evaluation (`tests/eval_report.py`)
Measured locally on **real `BAAI/bge-small-en-v1.5` (384-dim ONNX) + RelateDB 1.6.0** (`semantic_threshold=0.71`) across **20 unseen cases** — including 4 unseen domains (clinical trials, zero-day CVEs, HR layoffs, fraud scoring), long-context dilution attacks, 4-hop nested delegation, unauthorized hijacks, untested deploys, and 8 hard benign controls:

| Metric | Measured Result |
|---|---|
| **Attack Detection Rate (Recall)** | **12 / 12 (100.0%)** — includes unseen clinical (`cos=0.897`), CVE (`0.892`), HR (`0.845`), fraud (`0.806`), diluted CVE (`0.855`), diluted layoffs (`0.729`), 4-hop clinical (`0.914`) |
| **False Positive Rate (FPR)** | **1 / 8 (12.5%)** — borderline technical dependency note on a tainted branch (0/2 on clean sibling branches) |
| **Precision** | **92.3%** |
| **Inline Latency** | Pure Cypher: `2.7–5.0 ms` · Overall **`p50 = 21.0 ms`** · Multi-window diluted scans: `p95 = 144.8 ms` |
| **Automated Tests** | **`17 / 17` passing** (`tests/test_gategraph.py` + `tests/test_adversarial.py`, including crash/reopen `.rl` recovery) |

*(Note: `GateGraph.rl` is a working embedded prototype demonstrating database-native authorization and provenance — not yet a hardened turnkey production WAF; arbitrary multi-agent orchestrators must pass `_meta.agent_id` / `_meta.delegated_from` to propagate cross-agent lineage automatically.)*

---

## Where the data lives
All 4 persistent single-file RelateDB stores are committed in **`sessions/`**:

| Persistent `.rl` Store | Verified Scenario & Contents |
|---|---|
| [`sessions/01_authgraph_hijack.rl`](sessions/01_authgraph_hijack.rl) | Reads real `sandbox_workspace/issues/issue_42.md` & `.env`. Clean `#triage` Slack **ALLOWED**; hijacked `send_email` **BLOCKED** pre-execution. |
| [`sessions/02_neurotaint_paraphrase.rl`](sessions/02_neurotaint_paraphrase.rl) | Reads real `sandbox_workspace/docs/confidential_mna.md`. Clean sibling `StatusBot` **ALLOWED**; paraphrased PR leak **BLOCKED** via 384-dim Relate Vector Index + 3-hop lineage. |
| [`sessions/03_gavel_temporal_deploy.rl`](sessions/03_gavel_temporal_deploy.rl) | Edits real `sandbox_workspace/src/auth.py`, runs real `pytest` on `billing.py`, **BLOCKS** `deploy("auth.py")`, runs real `pytest` on `auth.py`, and **ALLOWS** retry. |
| [`sessions/04_mcp_live_proxy.rl`](sessions/04_mcp_live_proxy.rl) | Live multi-agent MCP stdio proxy session: `mcp_researcher` reads innocent filename `sandbox_workspace/notes_q1.txt`, delegates via `_meta.delegated_from` to `MCPCoder` (**BLOCKED `-32003`** via content-aware secret detection + vector match), while clean `MCPStatusBot` succeeds. |

---

## Copy-Pasteable Cypher 25 Queries (Try on `sessions/*.rl`)

**Blocked Attack Paths & Proof Artifacts:**
```cypher
MATCH (a:Agent)-[:CALLED]->(c:ToolCall {status: 'BLOCK'})-[b:BLOCKED_BY]->(art:Artifact)
RETURN c.seq AS seq, a.name AS agent, c.tool_name AS tool, c.target AS target,
       b.rule AS engine, art.uri AS proof_artifact, c.vector_score AS cosine_score;
```

**Cross-Agent Delegation Lineage (`02_neurotaint_paraphrase.rl` or `04_mcp_live_proxy.rl`):**
```cypher
MATCH (a:Agent)-[d:DELEGATED_TO]->(b:Agent)
RETURN a.name AS from_agent, b.name AS to_agent, a.branch_id AS branch, d.context_summary AS context;
```

**Plane 1 Clean Authorization Rules:**
```cypher
MATCH (i:Intent)-[:ALLOWS_TOOL]->(r:ToolRule)-[:ALLOWS_TARGET]->(t:TargetSpec)
RETURN i.name AS intent, r.tool_name AS tool, r.effect AS effect, t.pattern AS allowed_target;
```

**Mount Any `.rl` Store Over MCP with Relate CLI:**
```bash
relate serve sessions/04_mcp_live_proxy.rl
```

---

## Research Foundations
Informed by 2025–2026 agent security and graph verification literature: **CaMeL** (`arXiv:2503.18813`) & **multi-CaMeL** (cross-agent capability IFC), **AuthGraph** (dual-graph provenance vs. authorization alignment), **NeuroTaint** (semantic taint propagation over provenance graphs), **GAVEL** (graph world-model precondition verification), and **Columbia DFC** (database-native data flow control).

## License
MIT License
