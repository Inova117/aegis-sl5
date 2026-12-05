# AEGIS-SL5 v2 — Verifiable Neuro-Symbolic Threat Intelligence & Attack-Graph Engine for Frontier AI Data Centers

> **Apart Research × Security Level 5 (SL5) Threat Intelligence & Threat Modelling Hackathon Submission**  
> Answering: *"Can LLMs scale up threat intelligence and threat modelling for AI data centres facing nation-state attackers?"*

**AEGIS-SL5 v2** is a defensive, production-grade **Proof-Carrying Threat Intelligence & Probabilistic Attack-Graph Platform** built for frontier AI laboratories defending multi-terabyte model weights against **RAND Operational Capacity 5 (OC5)** nation-state adversaries.

---

## What Makes AEGIS-SL5 v2 Scientifically & Operationally Different

1. **SHA-256 Merkle-Anchored Real Threat Intelligence (`src/intel/`):**
   - Live HTTPS ingestion from **MITRE ATLAS (170 techniques)**, **MITRE ATT&CK Enterprise STIX 2.1 (86 DC techniques + 13 APT groups including Volt Typhoon, Salt Typhoon, APT29, Lazarus, Equation)**, **CISA KEV (260 AI-DC/infra filtered vulnerabilities)**, and **16 NVD-verified AI infrastructure CVEs** (`CVE-2025-23266` NVIDIAScape, `CVE-2024-0132`, `CVE-2023-48022` ShadowRay, `CVE-2024-3094` XZ, `CVE-2024-21626` runc, etc.).
   - Okapi BM25 semantic search + one-click **Live Sync Upstream Feeds** (`POST /api/intel/sync`).
2. **Customizable AI Data Center Digital Twins (JSON/YAML Importer + Visual Editor):**
   - 3 built-in reference architectures (100K-GPU Frontier Training Supercluster, 16K-GPU Multi-Tenant Inference Fleet, Air-Gapped SL5 Vault) PLUS a **Topology Studio & JSON/YAML Importer** (`POST /api/architectures/import`) persisted in **SQLite WAL** (`custom_architectures`)—enabling CISOs to model custom air-gaps, HSM vaults, and GPU pods and run live Monte Carlo & Pareto optimization immediately.
3. **Deterministic 6-Gate Proof-Carrying Verification Kernel (`src/verifier/`):**
   - Audits every atomic claim—whether produced by our zero-key deterministic neuro-symbolic engine or by a **BYOK frontier LLM** (OpenAI / Anthropic / Gemini)—through 6 formal gates: `G1 Source Integrity`, `G2 Taxonomy Alignment`, `G3 Topology Reachability`, `G4 Shannon/Bandwidth Exfiltration Physics`, `G5 Kolmogorov & RAND OC Calibration`, and `G6 SHA-256 Merkle Receipt`.
4. **SQLite WAL Persistence + Human Analyst Sign-Off Workflow (`src/storage/db.ts`):**
   - Persists `threat_dossiers`, `claim_reviews`, `custom_architectures`, and `benchmark_runs` durably in native `node:sqlite` (WAL mode).
   - Human analysts inspect verbatim upstream MITRE/CISA/NVD citations, sign individual claims as **Analyst Confirmed / Disputed / Needs Escalation** (each chained via `reviewSha256` to the claim's Merkle leaf), finalize a **Signed Dossier (`signedBundleHash`)**, and export **JSON, Markdown, SARIF 2.1.0, and STIX 2.1 Bundles** (encoding human reviews as STIX `opinion` objects).
5. **Independent Crypto-Tamper Console & Reproducible CLI (`Verify Receipt` + `pnpm verify:receipt`):**
   - Paste any exported dossier JSON, click **`Simulate 1-Byte Tamper`** (mutating a CVE or probability), and watch independent SHA-256 Merkle verification pinpoint the exact compromised leaf in milliseconds—both in the UI and offline via `pnpm verify:receipt <file.json>`.
6. **Non-Circular 24-Scenario Structural Ablation + 95% Bootstrap CIs + Live BYOK LLM Benchmark (`src/benchmark/`):**
   - Independent ground-truth oracle (`src/benchmark/oracle.ts`, completely decoupled from `claimVerifier.ts`, zero synthetic strawman IDs).
   - Evaluates **3 offline ablation levels + Level 4 Live BYOK LLM mode** (`pnpm benchmark --provider openai|anthropic|gemini`) with 1,000-resample seeded 95% Bootstrap CIs and explicit False-Positive Rejection measurement.

---

## Verified Empirical Results (Non-Circular 24-Scenario Offline Ablation, 1,000× Bootstrap 95% CI)

| Pipeline | Citation Prec. [95% CI] | Tech F1 | **Hallucination Rej. [95% CI]** | False-Pos Rej. ↓ | Topo Valid | Physics Acc | **Brier ↓ [95% CI]** | Receipts |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **L1:** Lexical Extraction Only (No Gates) | 95.2% [87.5–100] | 92.2% | 0.0% [0–0] | 0.0% | 86.7% | 57.1% | 0.2042 [0.0951–0.3343] | 0.0% |
| **L2:** BM25 RAG + ID Existence Only | 100.0% [100–100] | 72.4% | 20.0% [0–50] | 0.0% | 86.7% | 57.1% | 0.1779 [0.0673–0.3142] | 0.0% |
| **L3:** AEGIS-SL5 Full 6-Gate Kernel | **100.0% [100–100]** | **81.4%** | **100.0% [100–100]** | **7.7%** | **100.0%** | **100.0%** | **0.0315 [0.0164–0.0502]** | **100.0%** |

> *Honest Trade-Off Note:* AEGIS-SL5's strict Gate 2 taxonomy layer check yields a measured 7.7% false-positive rate (1/13 valid claims: cross-layer L3→L1 RDMA snooping in `SCN-05`), documented and analyzed in [TECHNICAL_REPORT.md](./TECHNICAL_REPORT.md).

---

## Quickstart (Zero API Keys Required)

**Requirements:** Node.js `>= 22.5` (native `node:sqlite`) and `pnpm`.

```bash
# 1. Install dependencies
pnpm install

# 2. (Optional) Live-sync MITRE ATLAS, ATT&CK STIX 2.1, and CISA KEV over HTTPS
pnpm sync:intel

# 3. Run full 68-test automated verification suite (math, 6 gates, SQLite WAL, YAML import, oracle, OpenRouter, API)
pnpm test

# 4. Run the non-circular 24-scenario empirical ablation
pnpm benchmark

# 4b. (Optional) Multi-LLM live evaluation via single OpenRouter key (saves raw reproducible traces)
OPENROUTER_API_KEY=... pnpm benchmark:llm --providers openrouter --models anthropic/claude-3.5-sonnet,openai/gpt-4o-mini,google/gemini-2.0-flash-001,meta-llama/llama-3.3-70b-instruct

# 5. Build and launch the full-stack production Operations Room
pnpm build && pnpm start
# Open http://127.0.0.1:3085
```

Independent offline cryptographic receipt verification CLI:
```bash
pnpm verify:receipt ./path/to/exported-dossier.json
```

---

## 3-Minute Judge Walkthrough

1. **Attack Graph Ops + Custom Topology Import (45s):** Open `http://127.0.0.1:3085` on the **100K-GPU Frontier Training Supercluster** under **OC5** (`P(Exfil) = 79.8%`). Click **`Edit/Import`** in the top bar to clone the cluster, cut an edge to model an air-gap (or import the included YAML sovereign B200 template), save to SQLite, and watch the graph + Monte Carlo recompute live.
2. **6-Gate Claim Auditor & Human Analyst Sign-Off (60s):** Open **`6-Gate Auditor & Sign-Off`**, click **`Red-Team Hallucination Stress`**, inspect why Gate 1 blocks `CVE-2025-99412`, Gate 4 refutes 12-hour DNS tunneling of 2T FP8 weights, and Gates 3/5 catch reverse hops + monotonicity breaks. Sign a claim as **`Analyst Confirmed`**, click **`Finalize Signed Dossier`**, and export a **STIX 2.1** or **SARIF 2.1.0** bundle.
3. **Independent Crypto-Tamper Console (35s):** Click **`Verify / Tamper Console →`** (or the **`Verify Receipt`** tab), click **`Simulate 1-Byte Tamper`**, and watch the independent Merkle verifier immediately flag the exact compromised leaf SHA-256 and broken Merkle root.
4. **SL5 Pareto Optimizer & 24-Scenario Ablation (40s):** Open **`SL5 Defense Optimizer`** (991 exact portfolios solved down to `0.85%` OC5 risk at `$11.20M/yr`), then open **`24-Scenario Ablation`** to inspect the non-circular benchmark with 95% Bootstrap CIs and optional live BYOK LLM runner.

---

## Documentation
- **[ARCHITECTURE.md](./ARCHITECTURE.md)** — Formal mathematical & cryptographic architecture specification.
- **[TECHNICAL_REPORT.md](./TECHNICAL_REPORT.md)** — Apart Research publication-style technical paper with non-circular ablation, 95% Bootstrap CIs, and honest failure-mode analysis.
