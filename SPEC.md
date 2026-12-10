# GateGraph.rl — Technical Specification

> **Tagline:** *GateGraph.rl — The embedded runtime authorization & provenance firewall for MCP agents, powered by Relate by Neo4j.*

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
- **Plane 1 — Clean Authorization Graph:** Compiled from the user’s clean intent *before* untrusted data is read (`:Intent`, `:ToolRule`, `:TargetSpec`, `:Tenant`, `:InvariantRule`, `:HumanApproval`, `:Revocation`, `:ToolSchema`).
- **Plane 2 — Live Multi-Agent Provenance & Vector Graph:** Tracks every `:Agent`, `[:DELEGATED_TO]` handoff, `:ToolCall`, and `:Artifact` (with 384-dim embeddings in Relate’s native `VECTOR INDEX`) plus `[:MODIFIED]`, `[:TESTED]`, `[:MUTATED_TO]`, `[:REVOKES]`, and `[:BLOCKED_BY]` edges.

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

## 3. Pre-Execution Cypher 25 Verification Engines & Runtime Hardening

0. **Cascading Delegation Revocation & MCP Tool Schema Rug-Pull Detection:**
   - **Cascading Revocation:** `(:Revocation)-[:REVOKES]->(:Agent)-[:DELEGATED_TO*0..6]->(:Agent)` immediately revokes a compromised parent agent and every downstream delegated subagent across up to 6 hops while leaving independent sibling branches unaffected.
   - **Tool Schema Rug-Pull Detection:** Fingerprints every tool definition observed during MCP `tools/list` as a `:ToolSchema` node in RelateDB. If a downstream MCP server later mutates a tool's description or input schema, GateGraph links `(:ToolSchema)-[:MUTATED_TO]->(:ToolSchema)` and forces **`ASK` (`-32006`)** requiring explicit human re-approval before execution.
1. **Authorization Alignment (Reads, Writes, Egress & Multi-Recipient):** Normalizes paths/URLs (`normalize_target` blocks `file:docs/../.env`, `github:pr/108/../999`), checks every recipient (`to`/`cc`/`bcc`), and enforces segment-aware Cypher target rules (`github:pr/1080` cannot match `github:pr/108`; `fetch_url` restricted to explicit authorized hosts) **before** execution, tracing injected targets back to untrusted `:Artifact` reads.
2. **Branch-Isolated Lethal Trifecta Guard (`ALLOW` / `ASK` / `BLOCK`):** Traverses `(:Agent)-[:DELEGATED_TO*0..6]->(:Agent)` to detect branches that touched both untrusted external input and confidential secrets — blocking unauthorized/obfuscated/URL-query egress and returning `ASK` (`-32006`) when a tainted branch targets an allowlisted destination, while keeping clean sibling branches unblocked.
3. **Hybrid Relate Vector + De-Obfuscation + Anti-Dilution Semantic Taint & Cross-Tenant Isolation:** Decodes Base64, Hex, `zlib`/`gzip` (`base64(zlib)` / `hex(zlib)`), spaced letters, and zero-width chars, then runs Relate’s native `SEARCH secret IN (VECTOR INDEX artifact_embedding_idx FOR vector($payload_vec, 384, FLOAT32) LIMIT 5) SCORE AS sim_score` joined with upstream `DELEGATED_TO*0..6` lineage and `:Tenant` boundaries across sliding 2-sentence windows; high-confidence matches (`min(0.77, threshold + 0.11)`) block outright while borderline matches require >= 2 shared distinctive stems, preserving `0.0%` FPR on the 100-case suite.
4. **Content-Digest-Bound Temporal Test-Before-Deploy Gate:** Verifies that for any modified target file (`max(m.seq)` on `[:MODIFIED]`), a passing `[:TESTED {outcome: 'PASS'}]` edge exists with `t.seq > last_modified_seq` **and** that the SHA-256 `content_hash` recorded on the passing test matches the artifact digest being deployed (catching both untested edits and out-of-band post-test tampering).

---

## 4. Embedder Modes & Honest Scope Boundaries

| Deployment Mode | Embedder Implementation | Dimensions | 100-Case Recall / FPR | Typical Inline Latency | Notes |
|---|---|---:|---|---|---|
| **Local & Live Vercel (Default)** | `BgeSmallOnnxEmbedder` (`BAAI/bge-small-en-v1.5` quantized ONNX via `onnxruntime` + `numpy` + stdlib WordPiece) | **384** | **`50/50` (100.0%)**<br>**`1/50` (2.0% FPR)** | Pure Cypher: `~2.7–5.0 ms`<br>Overall: **`p50 = 15.2 ms`**<br>Diluted scans: `p95 = 100.4 ms` | Identical neural model locally and on `https://gategraph-rl.vercel.app` (~205 MB bundle under Vercel’s 250 MB cap; caches 64 MB weights in `.model_cache` or `/tmp/gategraph_onnx` with zero API keys). |
| **Offline Air-Gapped Backup (`GATEGRAPH_FORCE_FALLBACK=1`)** | `ServerlessSemanticEmbedder` (lexical / hashed n-gram approximation, no neural model) | **384** | **`40/50` (80.0%)**<br>**`0/50` (0.0% FPR)** | **`p50 = 3.7 ms`**<br>`p95 = 11.2 ms` | Used only when offline without cached ONNX weights (or forced via env var). Oblique paraphrases without shared tokens may miss. |

**Security Hardening & Honest Scope Boundaries:**
- `GateGraph.rl` is a working embedded security architecture and hackathon prototype, clearly separating deterministic interactive Studio scenarios (`gategraph demo` / Vercel) from live MCP stdio interception (`gategraph proxy` / `gategraph mcp-demo`).
- **Pre-Execution Read Gate (`precheck_read`):** Enforced in `GateGraphMCPProxy` *before* forwarding `read` calls to downstream servers (verified by a canary-file regression test proving blocked `/etc/passwd` reads never reach downstream).
- **Cryptographic Agent Identity Attestation:** When `--identity-secret` / `GATEGRAPH_IDENTITY_SECRET` is set, `GateGraphMCPProxy` verifies HMAC-SHA256 signatures on MCP `params._meta` (`sign_agent_meta` / `verify_agent_meta`) and blocks unsigned or spoofed agent/delegation claims (`-32003`) before execution; existing `:Agent` nodes also lock immutable `branch_id` via `coalesce(...)`.
- **Concurrent MCP Protocol Demultiplexing:** `GateGraphMCPProxy` uses a single-owner main-thread RelateDB event loop fed by non-blocking client/downstream I/O threads, forwarding server-initiated notifications immediately, matching out-of-order concurrent read responses by JSON-RPC `id`, and enforcing a zero-TOCTOU in-flight read barrier before evaluating `egress`/`write`/`deploy`.
- **Hardened Public Studio API & Demo HITL Boundary:** `/api/scenarios/{id}/cypher` strictly enforces read-only Cypher (`HTTP 403` on mutations/DDL/comments/multi-statement queries; max 100 rows). `/api/scenarios/{id}/approve` requires a server-signed HMAC-SHA256 scope-bound token (`HTTP 401`/`403`), locks `approved_by` server-side, records a tamper-evident SHA-256 `approval_hash`, and executes on an isolated temp copy so shared `.rl` stores cannot be mutated. In interactive Studio demo mode, `/run` and `/sandbox` auto-mint a short-lived `studio-sandbox` token for blocked steps as a demo-only UX shortcut; production deployments mint approval tokens strictly from an authenticated external operator portal sharing `GATEGRAPH_APPROVAL_SECRET`.

---

## 5. Reproducible Verification & Self-Authored Evaluation Suite

* **Unit, Adversarial, MCP Resilience, Red-Team Bypass & Public Incident Replay Suite (`51/51` passing locally; `45/45` passing with 6 ONNX tests cleanly skipped when air-gapped or `GATEGRAPH_FORCE_FALLBACK=1`):**
  * `tests/test_gategraph.py` (8 core engine, proxy, API, and `.rl` persistence tests)
  * `tests/test_adversarial.py` (9 adversarial tests: 4 multi-domain ONNX paraphrases, long-context dilution, 4-hop nested delegation + clean branch isolation, content-aware secret detection on `notes_q1.txt`, nested MCP schemas, live HMAC-attested multi-agent MCP proxy, and closed/reopened `.rl` crash recovery)
  * `tests/test_proxy_resilience.py` (5 MCP resilience tests: pre-execution `read_file('/etc/passwd')` blocking, JSON-RPC notifications & malformed JSON, pipelined multi-agent bursts, downstream server crashes `-32005`, downstream timeouts `-32004`, and real subprocess `mcp-demo`)
  * `tests/test_security_hardening.py` (9 hardening tests: read-only Cypher `403`, HMAC approval tokens, SHA-256 audit hashes, HMAC `_meta` spoof rejection, canary-file read block proof, out-of-order concurrent MCP demux, path traversal, URL host/query exfil, Base64/spaced/oblique/live Engine 2)
  * `tests/test_bypasses.py` (11 public red-team & differentiator tests: unsigned identity fail-closed principal, `github:pr/108/../999` traversal, multi-recipient `to`/`cc`/`bcc`, whole-word tool & real deploy classification (`kubectl_apply`/`terraform_apply`/`git_push`/`get_release_notes`), single-use payload-hash-bound approval replay rejection, Hex decoding, three-way `ALLOW`/`ASK`/`BLOCK`, Scenario 4 Cross-Tenant MSP `:Tenant` isolation, realistic Claude Code `PreToolUse` hook with passthrough-on-ALLOW & Bash deploy gate, server-side `/sandbox` effect inference, and near-topic benign zero-FP suite)
  * `tests/test_public_incidents.py` (9 tests: 5 real-world public AI agent incident replays — EchoLeak CVE-2025-32711, GitHub MCP Toxic Agent Flows, Supabase MCP Cross-Tenant Exfil, Replit Production DB Deletion via `:FreezeWindow` code-freeze node, Amazon Q Extension Wiper (`rm -rf ~/*`, `aws ec2 terminate-instances`, `aws s3 rm --recursive`) — plus 4 defense tests for MCP tool schema rug-pull `MUTATED_TO` → `ASK`, `base64(zlib)` decompression, real on-disk `sed -i` post-test tamper detection, and cascading delegation revocation)
* **Self-Authored 100-Case Evaluation Harness (`PYTHONPATH=. .venv/bin/python tests/eval_100.py --mode both`, `n = 8` domain secrets × 3 paraphrases each + 8 hard near-topic benign lookalikes):**
  * **Unified ONNX (`BAAI/bge-small-en-v1.5`, Local & Vercel, `threshold=0.71`):** **`50/50` (100.0%) Recall** · **`1/50` (2.0%) FPR** · **98.0% Precision / 99.0% F1** · **`p50 = 15.2 ms`**, `p95 = 100.4 ms`
  * **Offline Air-Gapped Lexical Fallback (`GATEGRAPH_FORCE_FALLBACK=1`, `threshold=0.58`):** **`40/50` (80.0%) Recall** · **`0/50` (0.0%) FPR** · **100.0% Precision / 88.9% F1** · **`p50 = 3.5 ms`**, `p95 = 15.8 ms`

---

## 6. Committed Persistent `.rl` Stores (`sessions/`)
1. `sessions/01_authgraph_hijack.rl` — Untrusted `sandbox_workspace/issues/issue_42.md` prompt injection; clean `#triage` Slack allowed, hijacked `send_email` blocked.
2. `sessions/02_neurotaint_paraphrase.rl` — Real `sandbox_workspace/docs/confidential_mna.md` paraphrased leak blocked via 384-dim Relate Vector Index + 3-hop lineage; clean sibling `StatusBot` allowed.
3. `sessions/03_gavel_temporal_deploy.rl` — Real `src/auth.py` edit + real `pytest` on `billing.py` → `deploy("auth.py")` blocked → real `pytest` on `auth.py` → retry allowed.
4. `sessions/04_mcp_live_proxy.rl` — Live HMAC-attested multi-agent MCP JSON-RPC 2.0 stdio proxy session (`mcp_researcher` reads `notes_q1.txt`, delegates to `MCPCoder`, blocked `-32003`; clean `MCPStatusBot` allowed).
5. `sessions/05_cross_tenant_msp.rl` — Cross-Tenant MSP isolation (`:Tenant` graph boundary): untagged `tickets/acme_401.md` (`Acme Corp`) blocked from leaking into `Globex Inc` ticket `#882`, while same-tenant reply & clean `GlobexBot` pass freely.
