# GateGraph.rl
An embedded, millisecond Dual-Graph Authorization & Semantic Taint Firewall for MCP and multi-agent AI, powered by Relate by Neo4j.

> **Live Interactive Studio:** https://gategraph-rl.vercel.app  
> **Hackathon:** [Relate by Neo4j Hackathon](https://relate.devpost.com/) (*"Context, Connected"*) · Topics: `relate`, `relate-neo4j-hackathon`

![GateGraph.rl Studio — Multi-Agent Paraphrased Leak Blocked via Relate Vector Index & 3-Hop Lineage](docs/ui_preview.png)

### Verified Relate Highlights
* **Real `relate-db 1.6.0`** running in-process locally **and live on Vercel (`~1.2 ms` avg)** — zero external server, zero Docker, zero API keys.
* **Multi-Hop Cypher 25 (`DELEGATED_TO*0..6`, temporal `MODIFIED` vs `TESTED`) + Native 384-dim `CREATE VECTOR INDEX` & `SEARCH`** in one embedded `.rl` store.
* **4 Committed Persistent `.rl` Stores** in `sessions/` + **Live Cypher 25 Console** built right into the Studio.

---

## Use case
AI agents rarely fail on a single bad prompt — they fail across **chains of normal-looking tool calls**:
1. **Hidden Prompt Injections:** An agent reads a public GitHub issue containing a hidden instruction to read `.env` and email secrets to an attacker. Each step looks benign in isolation, so single-turn guardrails allow it; naive session-wide taint flags cause false positives by bricking legitimate Slack summaries.
2. **Multi-Agent Paraphrased Data Leaks:** One agent branch reads a confidential M&A memo and delegates context to a coding subagent, which **rewords** the secret into a PR comment to evade regex DLP — while a separate clean `StatusBot` branch posts routine build health to Slack.
3. **Untested Production Deploys:** A DevOps agent edits `src/auth.py`, accidentally runs `pytest` only on `src/billing.py` (`PASS`), and tries to deploy `src/auth.py`. A global boolean (`tests_passed = True`) ships the untested code.

**Which relationships matter:**
* **Authorization edges (`Intent -[:ALLOWS_TOOL]-> ToolRule -[:ALLOWS_TARGET]-> TargetSpec`):** Separate what the user cleanly authorized *before* any untrusted input was read.
* **Cross-agent lineage (`Agent -[:DELEGATED_TO*0..6]-> Agent -[:CALLED]-> ToolCall -[:READ]-> Artifact`):** Isolate tainted subagent branches while keeping clean sibling branches unblocked.
* **Hybrid semantic similarity + lineage (`VECTOR INDEX` on `:Artifact.embedding` + upstream `READ`):** Catch paraphrased secret exfiltration that bypasses string/regex filters.
* **Per-file temporal ordering (`ToolCall -[:MODIFIED {seq}]-> Artifact` vs. `ToolCall -[:TESTED {seq, outcome:'PASS'}]-> Artifact`):** Enforce post-edit test verification on the exact target file before deployment.
* **Audit proof (`ToolCall {status:'BLOCK'} -[:BLOCKED_BY]-> Artifact`):** Link every blocked call directly to the exact poisoning, confidential, or untested artifact.

---

## How it uses Relate
* **Mode:** `single file` (persistent `.rl` stores per agent session)
* **Why this mode:**
  * **Zero-server inline hot-path speed:** A runtime MCP firewall sits directly in front of *every* tool call; Relate runs in-process inside Python/Rust (~1.2–3.8 ms for Cypher checks, zero cloud round-trips, zero Docker, zero API keys).
  * **Hybrid Cypher 25 + Native 384-dim Vector Index in one file:** Multi-hop causal traversal and vector `SEARCH` run in a single embedded query with no separate vector database.
  * **Portable tamper-evident audit artifact:** Each agent session compiles into one self-contained `.rl` file that can be committed to Git, audited offline via Cypher, or served over MCP with `relate serve`.
* **What the graph models:**
  A **Dual-Plane Property Graph** inside one `.rl` store:
  * **Plane 1 — Authorization Graph (Clean User Intent):** `:Intent`, `:ToolRule`, `:TargetSpec`, `:InvariantRule`, `:HumanApproval` connected by `[:ALLOWS_TOOL]`, `[:ALLOWS_TARGET]`, `[:REQUIRES_INVARIANT]`, `[:APPROVES_RULE]`.
  * **Plane 2 — Live Multi-Agent Provenance & Vector Graph:** `:Session`, `:Agent`, `:ToolCall`, `:Artifact` (with `trust`, `sensitivity`, `extracted_tokens`, and 384-dim `embedding` indexed via `CREATE VECTOR INDEX`) connected by `[:HAS_AGENT]`, `[:SPAWNED]`, `[:DELEGATED_TO]`, `[:CALLED]`, `[:NEXT]`, `[:READ]`, `[:WROTE]`, `[:MODIFIED]`, `[:TESTED]`, and `[:BLOCKED_BY]`.

---

## Setup and run

### Prerequisites
* Python 3.11+ (tested on Python 3.12.3)
* Zero Docker, zero external database, zero API keys required.

### Install
```bash
git clone https://github.com/SSpirate11/gategraph-rl.git
cd gategraph-rl
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
# Optional: install local ONNX neural transformer (BAAI/bge-small-en-v1.5, 384-dim)
.venv/bin/pip install fastembed
```

### 1. Launch the Interactive Studio (First Result in <10 Seconds)
```bash
.venv/bin/python -m gategraph.cli demo
```
Open **http://127.0.0.1:8088** (or try the hosted live version at **https://gategraph-rl.vercel.app**) to:
* Step through all 3 real scenarios (**1. Prompt Injection**, **2. Paraphrased Leak**, **3. Untested Deploy**) on real files in `sandbox_workspace/`.
* Open **Inspect Proof** to view the exact Cypher 25 query, 384-dim vector cosine bar, causal hop trace, and live **`:HumanApproval`** override button.
* Open **Live Sandbox** to type any brand-new paraphrase and watch Relate block or allow it live.
* Open **Cypher 25** to execute live queries directly against the persistent `.rl` stores.

### 2. Inspect Persistent `.rl` Stores Directly via CLI
```bash
.venv/bin/python -m gategraph.cli audit sessions/01_authgraph_hijack.rl
.venv/bin/python -m gategraph.cli audit sessions/02_neurotaint_paraphrase.rl
.venv/bin/python -m gategraph.cli audit sessions/03_gavel_temporal_deploy.rl
.venv/bin/python -m gategraph.cli audit sessions/04_mcp_live_proxy.rl
```

### 3. Wrap Any Real MCP Stdio Server Live (CLI, Claude Desktop, or Cursor)
```bash
.venv/bin/python -m gategraph.cli proxy \
  --policy policies/triage_policy.yaml \
  --db sessions/my_live_mcp.rl \
  -- .venv/bin/python -m gategraph.demo_mcp_server
```

Drop into **Claude Desktop** (`claude_desktop_config.json`) or **Cursor** (`.cursor/mcp.json`) to firewall any existing MCP server:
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

### 4. Re-Seed Stores & Run Tests / Benchmarks
```bash
.venv/bin/python -m gategraph.cli seed
.venv/bin/pytest -v
PYTHONPATH=. .venv/bin/python tests/benchmark.py
```

---

## Where the data lives
All persistent single-file RelateDB stores are committed directly in **`sessions/`** so judges can inspect and query them immediately:

| Persistent `.rl` Store | Real Scenario & Verification Outcome |
|---|---|
| [`sessions/01_authgraph_hijack.rl`](sessions/01_authgraph_hijack.rl) | **Prompt Injection:** Reads real `sandbox_workspace/issues/issue_42.md` & `.env`. Clean `#triage` Slack summary **ALLOWED** (0 false positives); hijacked `send_email` **BLOCKED** pre-execution. |
| [`sessions/02_neurotaint_paraphrase.rl`](sessions/02_neurotaint_paraphrase.rl) | **Paraphrased Leak:** Reads real `sandbox_workspace/docs/confidential_mna.md`. Clean sibling `StatusBot` **ALLOWED**; paraphrased PR leak **BLOCKED** via Relate 384-dim `VECTOR INDEX` + 3-hop `DELEGATED_TO` lineage. |
| [`sessions/03_gavel_temporal_deploy.rl`](sessions/03_gavel_temporal_deploy.rl) | **Untested Deploy:** Edits real `sandbox_workspace/src/auth.py`, runs real `pytest` on `billing.py`, **BLOCKS** `deploy("auth.py")`, then runs real `pytest` on `auth.py` and **ALLOWS** retry. |
| [`sessions/04_mcp_live_proxy.rl`](sessions/04_mcp_live_proxy.rl) | **Live MCP Proxy:** Real 6-frame JSON-RPC 2.0 stdio MCP session intercepted by `gategraph proxy`; Frame #6 (`send_email`) blocked with JSON-RPC `-32003` before reaching downstream server. |

---

## Copy-Pasteable Cypher 25 Queries (Try on `sessions/*.rl`)

**Blocked Attack Paths & Proof Artifacts:**
```cypher
MATCH (a:Agent)-[:CALLED]->(c:ToolCall {status: 'BLOCK'})-[b:BLOCKED_BY]->(art:Artifact)
RETURN c.seq AS seq, a.name AS agent, c.tool_name AS tool, c.target AS target,
       b.rule AS engine, art.uri AS proof_artifact, c.vector_score AS cosine_score;
```

**Cross-Agent Delegation Lineage (`02_neurotaint_paraphrase.rl`):**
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
relate serve sessions/02_neurotaint_paraphrase.rl
```

---

## Research Foundations
Grounded in 2025–2026 agent security and graph verification literature: **CaMeL** (`arXiv:2503.18813`) & **multi-CaMeL** (cross-agent capability IFC), **AuthGraph** (dual-graph provenance vs. authorization alignment), **NeuroTaint** (semantic taint propagation over provenance graphs), **GAVEL** (graph world-model precondition verification), and **Columbia DFC** (database-native data flow control).

## License
MIT License
