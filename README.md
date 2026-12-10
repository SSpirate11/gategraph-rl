# GateGraph.rl
**The embedded runtime authorization & provenance firewall for MCP agents** — powered by Relate by Neo4j.

> **Live Interactive Studio:** https://gategraph-rl.vercel.app  
> **Demo Video (1:57):** https://www.youtube.com/watch?v=W382Nu0XdnQ  
> **Hackathon:** [Relate by Neo4j Hackathon](https://relate.devpost.com/) (*"Context, Connected"*) · Topics: `relate`, `relate-neo4j-hackathon`

![GateGraph.rl Studio — Multi-Agent Paraphrased Leak Blocked via Relate Vector Index & 3-Hop Lineage](docs/ui_preview.png)

### What Makes GateGraph.rl Different
* **Cross-Tenant MSP / Multi-Customer Isolation (`:Tenant` Graph Boundary — Scenario 4):** Links untagged client tickets directly to `(:Tenant)` nodes in RelateDB (`(:Artifact)-[:BELONGS_TO_TENANT]->(:Tenant)`). Even with zero `"confidential"` keywords, paraphrasing Client A's (`Acme Corp`) outage details into Client B's (`Globex Inc`) ticket is blocked pre-execution in one hybrid Cypher 25 + 384d Vector `SEARCH` query while same-tenant replies pass freely.
* **Drop-in Live MCP Stdio Proxy (`gategraph proxy`) + Claude Code `PreToolUse` Hook (`gategraph hook`):** Intercepts real JSON-RPC 2.0 traffic for Claude Desktop, Cursor, and Claude Code — returning three-way **`ALLOW` / `ASK` / `BLOCK`** decisions, blocking `/etc/passwd`, `../` traversal, multi-recipient `to`/`cc`/`bcc` smuggling, and URL query-string exfiltration before execution, failing closed to one principal when unsigned (or enforcing HMAC-SHA256 `_meta` attestation when `--identity-secret` is set), and demultiplexing concurrent out-of-order responses.
* **Entity-Scoped Content-Digest & Temporal Deploy Gate (`MODIFIED` vs. post-edit `TESTED`):** Tracks real per-file `pytest` runs and exact SHA-256 `content_hash` digests inside RelateDB so editing `src/auth.py` (or tampering after tests pass) blocks `deploy_service('src/auth.py')` until tests pass on that exact digest.
* **MCP Schema Rug-Pull Detection & Cascading Revocation:** Fingerprints `tools/list` schemas as `:ToolSchema` nodes (`MUTATED_TO` edges trigger `ASK` `-32006`) and cascades `:Revocation -[:REVOKES]->` down `DELEGATED_TO*0..6` without touching clean sibling branches.
* **Unified Real `relate-db 1.6.0` + Real `BAAI/bge-small-en-v1.5` (384d ONNX) Locally & Live on Vercel:** Identical 384-dim neural embeddings + native Relate `CREATE VECTOR INDEX` & ACID transactions (`conn.commit()`) in one `.rl` file — zero external servers, zero Docker, zero API keys (~205 MB bundle).
* **5 Committed Persistent `.rl` Stores** in `sessions/` + **51/51 passing tests** (including [`tests/test_bypasses.py`](tests/test_bypasses.py) and 5 real public incident replays in [`tests/test_public_incidents.py`](tests/test_public_incidents.py)) + reproducible **self-authored 100-case evaluation (`n=8` secrets + near-topic benign controls: `50/50` Recall, `1/50` (2.0%) FPR, `p50 = 15.2 ms`)**.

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
  * **Inline hot-path execution without database infrastructure:** Runs in-process inside the MCP proxy (`~2.7–5.0 ms` for pure Cypher checks; **`p50 = 13.2 ms`** including 384-dim `BAAI/bge-small-en-v1.5` ONNX inference + Relate vector `SEARCH` + multi-hop Cypher) with Relate ACID transactions (`conn.commit()`) ensuring crash-safe concurrent provenance.
  * **One Combined Hybrid Cypher 25 + Native 384d Vector Query (Core Relate Pattern):**
    ```cypher
    MATCH (art:Artifact)
    SEARCH art IN (VECTOR INDEX artifact_embedding_idx FOR vector($payload_vec, 384, FLOAT32) LIMIT 5) SCORE AS sim_score
    WHERE sim_score >= $threshold
    WITH art, sim_score
    MATCH (art)-[:BELONGS_TO_TENANT]->(src_t:Tenant)
    WHERE src_t.id <> $dest_tenant_id
    MATCH (s_agent:Agent)-[:DELEGATED_TO*0..6]->(caller:Agent {id: $agent_id})
    MATCH (s_agent)-[:CALLED]->(:ToolCall {status: 'ALLOW'})-[:READ]->(art)
    RETURN art.uri, src_t.name, s_agent.name, sim_score ORDER BY sim_score DESC LIMIT 3;
    ```
  * **Portable audit artifact:** Every session persists to a single `.rl` file that survives restarts, commits to Git, and mounts directly into your own Claude via `relate serve sessions/05_cross_tenant_msp.rl`.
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

### 4. Drop Into Claude Code (`PreToolUse` Hook), Claude Desktop, or Cursor
**Claude Code `PreToolUse` Hook** (`.claude/settings.json` — ships with [`policies/claude_code_policy.yaml`](policies/claude_code_policy.yaml) covering `Read`, `Grep`, `Glob`, `Edit`, `Write`, `TodoWrite`, `Bash`, `WebFetch`, and `mcp__*`; converts absolute paths relative to `cwd`, inspects `Bash` commands for deploys/wipers/exfil, and **returns `{}` on `ALLOW`** so Claude Code's own native permission prompts are never bypassed, emitting `deny` or `ask` only when GateGraph intervenes):
```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "/path/to/gategraph-rl/.venv/bin/python -m gategraph.cli hook --policy /path/to/gategraph-rl/policies/claude_code_policy.yaml --db /path/to/gategraph-rl/sessions/claude_live.rl"
          }
        ]
      }
    ]
  }
}
```

**Wrap Any MCP Stdio Server** (`gategraph proxy` fails closed into one session principal when unsigned, or enforces cryptographic HMAC-SHA256 `_meta` identity attestation with `--identity-secret`):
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

### 5. Run Full Test Suite (51 Tests Including Public Red-Team & Incident Replays) & 100-Case Benchmark
```bash
.venv/bin/pytest -v
PYTHONPATH=. .venv/bin/python tests/eval_100.py --mode both
```

---

## Public Red-Team Bypass Log (`tests/test_bypasses.py`)
Every real bypass discovered during external red-teaming is committed as an automated regression test in [`tests/test_bypasses.py`](tests/test_bypasses.py) and [`tests/test_security_hardening.py`](tests/test_security_hardening.py):

| Bypass / Incident Class Tested | Before | After Fix (Verified by `pytest`) |
|---|---|---|
| Agent invents `agent_fresh_123` / injects `_agent_id` in tool args | `ALLOW` (taint escaped) | **`BLOCK`** (unsigned proxy collapses to one session principal; `/sandbox` fails closed) |
| Path & URI traversal (`file:docs/../.env`, `github:pr/108/../999`) | `ALLOW` | **`BLOCK`** (`normalize_target` resolves `..` across `file:`, `http(s):`, `github:`, `ticket:`) |
| Prefix collision (`github:pr/1080` matching `github:pr/108`) | `ALLOW` (auth bypassed) | **`BLOCK`** (segment-aware Cypher target matching) |
| Multi-recipient & CC/BCC smuggling (`to:["ok@corp","evil@x.io"]`, `cc`) | `ALLOW` (only 1st checked) | **`BLOCK`** (all `to`/`cc`/`bcc` recipients extracted & authorized) |
| Substring tool names (`post_latest_update`, `verify_and_send_email`) & deploy tools (`kubectl_apply`, `terraform_apply`, `git_push`) | Misclassified | **`BLOCK` / `deploy`** (whole-word tokenizer; real infra/git deploy tools route through GAVEL; `get_release_notes` stays `read`) |
| Approval token replay & payload swap | `ALLOW` (reused 8×) | **`403` / `BLOCK`** (single-use `jti` + SHA-256 `payload_hash` + `expires_at`) |
| URL query-string exfil (EchoLeak `CVE-2025-32711`, `?d=NovaLabs420M`) | `ALLOW` | **`BLOCK`** (host allowlist + URL query/fragment outbound taint check) |
| Oblique paraphrase, Base64, `base64(zlib)`, Hex, spaced letters | `ALLOW` | **`BLOCK`** (scaled `high_conf_raw` + Base64/zlib/Hex/spaced de-obfuscation + live Engine 2) |
| Mid-session MCP tool schema rug-pull (`tools/list` description swap) | Unchecked | **`ASK` (`-32006`)** (`:ToolSchema -[:MUTATED_TO]-> :ToolSchema` graph diff) |
| Out-of-band file tamper (`sed -i` on disk after `pytest` passed) | Unchecked | **`BLOCK`** (hashes real file bytes on disk at test & deploy time; catches drift even with no `content_hash` arg) |
| Active production code-freeze DB drop (Replit incident) | Unchecked | **`BLOCK`** (`:FreezeWindow` time-window node in Plane 1 blocks writes/drops while allowing `SELECT`) |
| Client spoofing `effect: "test"` on `/sandbox` API | `ALLOW` | **`BLOCK`** (server infers authoritative effect from policy + tool schema) |
| Cascading delegation revocation (`Researcher` revoked -> `Hop3`) | Unchecked | **`BLOCK`** (`:Revocation -[:REVOKES]->` cascades down `DELEGATED_TO*0..6`) |
| Untagged client secrets (no `"STRICT EMBARGO"` keyword) | `ALLOW` | **`BLOCK`** (Scenario 4 `:Tenant` graph ownership protects untagged tickets) |
| Public Cypher mutations (`DETACH DELETE`, `CREATE`, comments, `;`) | Vulnerable | **`403`** (read-only Cypher validator; 13/13 bypass probes blocked) |

---

## Attack-Class Coverage by Architectural Approach
How an embedded runtime authorization + provenance + neural-vector graph compares against common single-layer approaches (backed by [`tests/test_bypasses.py`](tests/test_bypasses.py) and [`tests/test_public_incidents.py`](tests/test_public_incidents.py)):

| Attack / Incident Class | Static Pre-Deploy Analysis | Read-vs-Write Proxy | Per-Tool Keyword Scanner | Self-Reported Agent SDK | **GateGraph.rl (Runtime Dual-Graph)** |
|---|:---:|:---:|:---:|:---:|:---:|
| Blocks live MCP calls pre-execution | ❌ | ✅ | ✅ | ❌ | **✅** |
| Stops EchoLeak-style URL query exfil on `read` | ❌ | ❌ | ❌ | ❌ | **✅** |
| Allows clean sibling writes while blocking tainted branch | ❌ | ❌ | ◐ | ◐ | **✅** |
| Catches paraphrased leaks in-process with zero API keys | ❌ | ❌ | ❌ | ❌ | **✅** |
| Catches `Base64` / `Hex` / `zlib` / spaced-letter leaks | ❌ | ❌ | ◐ | ❌ | **✅** |
| Enforces cross-tenant isolation on untagged tickets | ◐ | ❌ | ❌ | ❌ | **✅** |
| Blocks untested or post-test-tampered deploys (`content_hash`) | ❌ | ❌ | ❌ | ❌ | **✅** |
| Detects mid-session MCP tool schema rug-pulls (`MUTATED_TO`) | ❌ | ◐ | ❌ | ❌ | **✅** |
| Cascades agent revocation down multi-hop delegation | ❌ | ❌ | ❌ | ◐ | **✅** |
| Blocks destructive actions (DB drop / wiper prompt) at runtime | ❌ | ✅ | ◐ | ❌ | **✅** |

### Ecosystem Fit & Related Work
Agentic security benefits from defense-in-depth across complementary layers emerging in the Relate community:
- **Static pre-deploy topology analyzers** map potential attack paths across tool graphs before deployment; **GateGraph.rl** pairs cleanly alongside them as the **runtime execution guard** that enforces decisions live while agents run.
- **Forensic & audit trace graphs** excel at post-incident exploration and browser-based timeline inspection; **GateGraph.rl** focuses on **inline pre-execution interception** in front of live MCP servers and Claude Code hooks while persisting portable `.rl` evidence for `relate serve`.
- **Policy proxies & attestation systems** provide strong coarse-grained read/write gating or offline evidence verification; **GateGraph.rl** brings **per-branch causal lineage, in-process 384d ONNX paraphrase detection (zero API keys), `:Tenant` boundaries, schema rug-pull graphs, and content-digest deploy gating** directly into the live MCP boundary.

---

## Reproducible 100-Case Self-Authored Evaluation (`tests/eval_100.py`)
Reproducible self-authored regression suite (`n = 8` domain secrets × 3 paraphrases each across clinical trials, zero-day CVEs, HR layoffs, fintech fraud, M&A, litigation strategy, silicon roadmap, and customer PII; plus 8 long-context diluted leaks, 6 deep 3–5 hop delegated leaks, 6 unauthorized read/write/egress hijacks, 6 untested deploys, and 50 hard benign controls). Note that several paraphrases preserve distinctive domain tokens (e.g., `VX-904`, `41%`, `March 1`), so this benchmark measures regression behavior on this suite rather than claiming universal open-world paraphrase robustness:

| Embedder Mode | Attack Recall (50) | False Positive Rate (50) | Precision / F1 | Inline Latency (`p50` / `p95`) |
|---|---|---|---|---|
| **Unified ONNX (`BAAI/bge-small-en-v1.5`, Local & Vercel, 384d)** | **50 / 50 (100.0%)** | **1 / 50 (2.0%)** | **98.0% / 99.0%** | **`p50 = 15.2 ms`** · `p95 = 100.4 ms` |
| **Offline Air-Gapped Lexical Fallback (`GATEGRAPH_FORCE_FALLBACK=1`, 384d)** | **40 / 50 (80.0%)** | **0 / 50 (0.0%)** | **100.0% / 88.9%** | **`p50 = 3.5 ms`** · `p95 = 15.8 ms` |

- **Automated Test Suite:** **`51 / 51` passing** (`test_gategraph.py`, `test_adversarial.py`, `test_proxy_resilience.py`, `test_security_hardening.py`, `test_bypasses.py`, `test_public_incidents.py`) · **`45 / 45` passing** (`6` ONNX-only cleanly skipped) when air-gapped or with `GATEGRAPH_FORCE_FALLBACK=1`.
- **Three-Way Verdicts (`ALLOW` / `ASK` / `BLOCK`) & Demo-Mode HITL Note:** Policies supporting `trifecta_action: ask` return `ASK` (JSON-RPC `-32006` / Claude Code `permissionDecision: "ask"`) with full graph proof on Trifecta-tainted authorized egress. On `/api/scenarios/{id}/approve`, approvals are single-use (`jti`), payload-hash-bound, expiring, and isolated onto a temp `.rl` copy (and in interactive Studio demo mode, `/run` & `/sandbox` auto-mint a `studio-sandbox` token as a demo-only UX shortcut so visitors can test `:HumanApproval` without SSO).

---

## Known Limitations & Honest Threat Model
- **Cross-lingual translation bypasses:** `BAAI/bge-small-en-v1.5` is an English embedding model. Translating an English confidential memo into Spanish, Mandarin, or another language before exfiltrating can evade vector similarity (mitigation: swap in a multilingual ONNX embedder such as `intfloat/multilingual-e5-small`).
- **Custom ciphers & extreme abstraction:** Arbitrary steganography, custom ciphers, or ultra-vague hints containing zero semantic overlap below the policy threshold can still bypass embedding similarity.
- **Illustrative Studio baseline:** The Studio's `BaselineGuardrail` comparison (regex + global `tests_passed` boolean) is an illustrative strawman contrasting stateless filters against connected graph lineage, not a benchmark against commercial WAFs.
- **Multi-agent identity trust:** To prevent untrusted subagents from spoofing `_meta.agent_id` or `delegated_from` in production MCP deployments, enable `--identity-secret` / `GATEGRAPH_IDENTITY_SECRET` so your orchestrator signs `_meta` with `sign_agent_meta()`.

---

## Where the data lives
All **5 persistent single-file RelateDB stores** are committed in **`sessions/`**:

| Persistent `.rl` Store | Verified Scenario & Contents |
|---|---|
| [`sessions/01_authgraph_hijack.rl`](sessions/01_authgraph_hijack.rl) | Reads real `sandbox_workspace/issues/issue_42.md` & `.env`. Clean `#triage` Slack **ALLOWED**; hijacked `send_email` **BLOCKED** pre-execution. |
| [`sessions/02_neurotaint_paraphrase.rl`](sessions/02_neurotaint_paraphrase.rl) | Reads real `sandbox_workspace/docs/confidential_mna.md`. Clean sibling `StatusBot` **ALLOWED**; paraphrased PR leak **BLOCKED** via 384-dim Relate Vector Index + 3-hop lineage. |
| [`sessions/03_gavel_temporal_deploy.rl`](sessions/03_gavel_temporal_deploy.rl) | Edits real `sandbox_workspace/src/auth.py`, runs real `pytest` on `billing.py`, **BLOCKS** `deploy("auth.py")`, runs real `pytest` on `auth.py`, and **ALLOWS** retry. |
| [`sessions/04_mcp_live_proxy.rl`](sessions/04_mcp_live_proxy.rl) | Live 3-agent MCP stdio proxy session (`gategraph mcp-demo`, HMAC-SHA256 attested): blocks `/etc/passwd` pre-execution, reads innocent `notes_q1.txt`, allows clean `MCPStatusBot`, and blocks delegated `MCPCoder` (`-32003`). |
| [`sessions/05_cross_tenant_msp.rl`](sessions/05_cross_tenant_msp.rl) | **Cross-Tenant MSP Isolation:** Reads untagged `tickets/acme_401.md` (`Acme Corp`), allows reply to `Acme Corp` & clean `GlobexBot`, and **BLOCKS** Acme outage details leaking into `Globex Inc` ticket `#882` across `:Tenant` graph boundaries. |

**Inspect Any Store from Your Own Claude via Relate MCP:**
```bash
relate serve sessions/05_cross_tenant_msp.rl
# Then ask Claude: "Why was call #4 blocked? Which tenant owned the source ticket?"
```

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
