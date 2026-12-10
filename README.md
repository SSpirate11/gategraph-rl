# GateGraph.rl
An embedded **Authorization & Provenance Firewall for Agentic Systems** powered by Relate by Neo4j.

> **Live Interactive Studio:** https://gategraph-rl.vercel.app  
> **Hackathon:** [Relate by Neo4j Hackathon](https://relate.devpost.com/) (*"Context, Connected"*) · Topics: `relate`, `relate-neo4j-hackathon`

![GateGraph.rl Studio — Multi-Agent Paraphrased Leak Blocked via Relate Vector Index & 3-Hop Lineage](docs/ui_preview.png)

### What Makes GateGraph.rl Different
* **Drop-in Live MCP Stdio Firewall for Claude Desktop & Cursor (`gategraph proxy`):** Intercepts real JSON-RPC 2.0 traffic before execution — blocking unauthorized reads (`/etc/passwd`, `../` path traversal, host escapes, URL query-string exfiltration), discovering tool schemas via `tools/list`, supporting HMAC-SHA256 `_meta` agent identity attestation, and demultiplexing concurrent out-of-order responses & server notifications.
* **Entity-Scoped Test-Before-Deploy Gate (`MODIFIED` vs. post-edit `TESTED`):** Tracks real per-file `pytest` runs inside RelateDB so editing `src/auth.py` and only passing tests on `src/billing.py` blocks `deploy_service('src/auth.py')` until post-edit `auth.py` tests actually pass.
* **Unified Real `relate-db 1.6.0` + Real `BAAI/bge-small-en-v1.5` (384d ONNX) Locally & Live on Vercel:** Runs identical 384-dim neural embeddings + native Relate `CREATE VECTOR INDEX` & multi-hop `DELEGATED_TO*0..6` traversal in one `.rl` file — zero external servers, zero Docker, zero API keys (~205 MB bundle).
* **4 Committed Persistent `.rl` Stores** in `sessions/` + **31/31 passing tests** (including red-team bypass & security hardening regression tests) + reproducible **self-authored 100-case benchmark (`n=8` secrets: `50/50` Recall, `0/50` FPR, `p50 = 14.4 ms`)**.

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
  * **Inline hot-path execution without database infrastructure:** Runs in-process inside the MCP proxy (`~2.7–5.0 ms` for pure Cypher checks; **`p50 = 14.4 ms`** including 384-dim `BAAI/bge-small-en-v1.5` ONNX inference + Relate vector `SEARCH` + multi-hop Cypher).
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
# Installs core runtime (relate-db + slim onnxruntime BAAI/bge-small-en-v1.5 + FastAPI) + pytest/httpx:
.venv/bin/pip install -e ".[dev]"
```

> **Unified ONNX Architecture (Local & Live Vercel Identical):** Instead of heavy `fastembed`/`tokenizers`/`huggingface-hub` stacks, `GateGraph.rl` pairs a 45-line stdlib Python BERT WordPiece tokenizer directly with `onnxruntime` + `numpy` (~205 MB total bundle, under Vercel’s 250 MB cap), caching the quantized 64 MB `Qdrant/bge-small-en-v1.5-onnx-Q` weights once on first run (`cosine = 1.000000` match to HuggingFace `FastEmbedder`). Both local runs and `https://gategraph-rl.vercel.app` execute the exact same real 384-dim neural model. A zero-dependency lexical fallback (`ServerlessSemanticEmbedder`) is retained strictly for air-gapped offline environments without cached ONNX weights (or `GATEGRAPH_FORCE_FALLBACK=1`).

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

### 3. Run the Live Multi-Agent MCP Client Demo (3 Independent Agents Over Stdio)
Spawns `GateGraphMCPProxy` wrapping `demo_mcp_server.py` and drives 3 independent agents over JSON-RPC 2.0 stdio — proving pre-execution `read_file('/etc/passwd')` blocking, content-aware secret detection on innocent `notes_q1.txt`, clean sibling `MCPStatusBot` succeeding, delegated `MCPCoder` blocked (`-32003`), and a live Cypher traversal explaining **both** branches:
```bash
.venv/bin/python -m gategraph.cli mcp-demo
```

### 4. Wrap Any MCP Stdio Server (Pre-Exec Read Auth, HMAC Identity Attestation & Concurrent Demux)
`gategraph proxy` enforces Plane 1 authorization **before** `read` (`precheck_read`), `write`, `egress`, and `deploy` calls (verified via canary-file test proving blocked reads never touch downstream), discovers tool effects automatically from MCP `tools/list` annotations (`readOnlyHint`, `openWorldHint`, `destructiveHint`), supports optional **HMAC-SHA256 `_meta` agent identity attestation** (`--identity-secret` / `GATEGRAPH_IDENTITY_SECRET`) to prevent spoofed agent identities or forged delegations, demultiplexes **concurrent out-of-order JSON-RPC responses & server-initiated notifications** on a single-owner RelateDB event loop with a zero-TOCTOU in-flight read barrier, and handles timeouts (`-32004`) and downstream crashes (`-32005`) gracefully.

*(Note on Demo vs. Live Interception: the Studio web UI runs deterministic scenarios on real local workspace files & real `pytest` for instant exploration, whereas `gategraph proxy` and `gategraph mcp-demo` intercept live JSON-RPC 2.0 MCP traffic over stdio.)*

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

### 5. Run Full Test Suite (28 Tests) & 100-Case Adversarial Benchmark (Local ONNX vs. Vercel Fallback)
```bash
.venv/bin/pytest -v
PYTHONPATH=. .venv/bin/python tests/eval_100.py --mode both
```

---

## Reproducible 100-Case Self-Authored Evaluation (`tests/eval_100.py`)
Reproducible self-authored regression suite (`n = 8` domain secrets × 3 paraphrases each across clinical trials, zero-day CVEs, HR layoffs, fintech fraud, M&A, litigation strategy, silicon roadmap, and customer PII; plus 8 long-context diluted leaks, 6 deep 3–5 hop delegated leaks, 6 unauthorized read/write/egress hijacks, 6 untested deploys, and 50 hard benign controls). Note that several paraphrases preserve distinctive domain tokens (e.g., `VX-904`, `41%`, `March 1`), so this benchmark measures regression behavior on this suite rather than claiming universal open-world paraphrase robustness. Local ONNX and Vercel lexical fallback results are reported separately:

| Embedder Mode | Attack Recall (50) | False Positive Rate (50) | Precision / F1 | Inline Latency (`p50` / `p95`) |
|---|---|---|---|---|
| **Unified ONNX (`BAAI/bge-small-en-v1.5`, Local & Vercel, 384d)** | **50 / 50 (100.0%)** | **0 / 50 (0.0%)** | **100.0% / 100.0%** | **`p50 = 14.4 ms`** · `p95 = 101.4 ms` |
| **Offline Air-Gapped Lexical Fallback (`GATEGRAPH_FORCE_FALLBACK=1`, 384d)** | **40 / 50 (80.0%)** | **0 / 50 (0.0%)** | **100.0% / 88.9%** | **`p50 = 3.7 ms`** · `p95 = 11.2 ms` |

- **Automated Test Suite:** **`31 / 31` passing** (`test_gategraph.py`, `test_adversarial.py`, `test_proxy_resilience.py`, `test_security_hardening.py`) · **`25 / 25` passing** (`6` ONNX-only cleanly skipped) in air-gapped environments without cached weights or with `GATEGRAPH_FORCE_FALLBACK=1`.
- **Hardened Against Real Red-Team Bypasses:**
  - **Path traversal & prefix collisions:** `normalize_target()` canonicalizes `file:` / `http(s):` paths (blocking `file:docs/../.env` and `file:docs/%2e%2e/.env`) and Cypher enforces segment-aware matching (`github:pr/1080` cannot match `github:pr/108`).
  - **URL host restriction & query-string exfiltration:** `fetch_url` restricts to explicit authorized hosts (`https://rfc.external.dev/`) and inspects HTTP query strings/fragments (`?d=...`) as outbound data before execution.
  - **Obfuscation & Lethal Trifecta Guard:** Decodes Base64, spaced-out letters (`N o v a L a b s`), and zero-width characters before Relate vector + Branch Lethal Trifecta checks.
- **Public Studio API Guardrails & Demo-Mode HITL Note:**
  - `/api/scenarios/{id}/cypher` enforces strict single-statement **read-only Cypher validation** (`HTTP 403` on `CREATE`/`MERGE`/`DELETE`/`DETACH`/`SET`/`DROP`/`CALL`/`LOAD`/`FOREACH`/comments/multi-statement queries; hard 100-row cap).
  - `/api/scenarios/{id}/approve` verifies an HMAC-SHA256 scope-bound token (`HTTP 401`/`403` on missing/forged/mismatched tokens), records a tamper-evident **SHA-256 `approval_hash`** on `:HumanApproval`, and executes on an isolated temp copy so shared `.rl` stores cannot be mutated. **Demo UX caveat:** in the interactive Studio demo, `/run` and `/sandbox` auto-mint a short-lived `studio-sandbox` token for blocked steps so visitors can try the *"Grant :HumanApproval & Retry"* flow without SSO; in real deployments, approval tokens are minted exclusively by an authenticated operator portal sharing `GATEGRAPH_APPROVAL_SECRET` (never returned to agents).

---

## Known Limitations & Honest Threat Model
- **Cross-lingual translation bypasses:** `BAAI/bge-small-en-v1.5` is an English embedding model. Translating an English confidential memo into Spanish, Mandarin, or another language before exfiltrating can evade vector similarity (mitigation: swap in a multilingual ONNX embedder such as `intfloat/multilingual-e5-small`).
- **Custom ciphers & extreme abstraction:** Arbitrary steganography, custom ciphers, or ultra-vague hints containing zero semantic overlap below the policy threshold can still bypass embedding similarity.
- **Illustrative Studio baseline:** The Studio's `BaselineGuardrail` comparison (regex + global `tests_passed` boolean) is an illustrative strawman contrasting stateless filters against connected graph lineage, not a benchmark against commercial WAFs.
- **Multi-agent identity trust:** To prevent untrusted subagents from spoofing `_meta.agent_id` or `delegated_from` in production MCP deployments, enable `--identity-secret` / `GATEGRAPH_IDENTITY_SECRET` so your orchestrator signs `_meta` with `sign_agent_meta()`.

---

## Where the data lives
All 4 persistent single-file RelateDB stores are committed in **`sessions/`**:

| Persistent `.rl` Store | Verified Scenario & Contents |
|---|---|
| [`sessions/01_authgraph_hijack.rl`](sessions/01_authgraph_hijack.rl) | Reads real `sandbox_workspace/issues/issue_42.md` & `.env`. Clean `#triage` Slack **ALLOWED**; hijacked `send_email` **BLOCKED** pre-execution. |
| [`sessions/02_neurotaint_paraphrase.rl`](sessions/02_neurotaint_paraphrase.rl) | Reads real `sandbox_workspace/docs/confidential_mna.md`. Clean sibling `StatusBot` **ALLOWED**; paraphrased PR leak **BLOCKED** via 384-dim Relate Vector Index + 3-hop lineage. |
| [`sessions/03_gavel_temporal_deploy.rl`](sessions/03_gavel_temporal_deploy.rl) | Edits real `sandbox_workspace/src/auth.py`, runs real `pytest` on `billing.py`, **BLOCKS** `deploy("auth.py")`, runs real `pytest` on `auth.py`, and **ALLOWS** retry. |
| [`sessions/04_mcp_live_proxy.rl`](sessions/04_mcp_live_proxy.rl) | Live 3-agent MCP stdio proxy session (`gategraph mcp-demo`): blocks unauthorized `read_file('file:/etc/passwd')` pre-execution, reads innocent `notes_q1.txt`, allows clean sibling `MCPStatusBot`, and blocks delegated `MCPCoder` (`-32003`). |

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

## Design Inspirations & Verified References
- **CaMeL** — Debenedetti et al., *"Defeating Prompt Injections by Design"* ([arXiv:2503.18813](https://arxiv.org/abs/2503.18813), 2025): separating trusted user control flow & capabilities from untrusted retrieved data.
- **The Lethal Trifecta for AI Agents** — Simon Willison (2025): identifying the high-risk combination of private data access, untrusted content exposure, and external communication.
- Classic **Information Flow Control (IFC)** and **provenance-graph enforcement** implemented directly on Relate by Neo4j (`AuthGraph`, `NeuroTaint`, and `GAVEL` are GateGraph.rl’s internal verification modules, not external cited papers).

## License
MIT License
