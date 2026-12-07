# AEGIS-SL5 — Judge Demo Script (90–120 Seconds) & Apart Research Submission Copy

> **Target Audience:** Apart Research × Security Level 5 (SL5) Judging Panel  
> **Live App URL (local):** `http://127.0.0.1:3085` (Zero API keys required; seeded intact reference dossier on clean boot)  
> **Printable Monograph URL:** `http://127.0.0.1:3085/monograph` (or offline [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html))  
> **Single Source of Truth:** All figures match [paper/results.json](./paper/results.json) verbatim (`N=10,000, seed=20261205`).

---

## Part 1 — Second-by-Second Live Judge Walkthrough (105s)

### `0:00 – 0:20` · Opening Hook & 1-Click Live Proof (`Run Judge Demo`)
1. Open `http://127.0.0.1:3085` (**Attack Graph Ops** on the 100K-GPU Frontier Training Supercluster under **RAND OC5**, showing `SL1 (28.4)` and `P(Exfil) = 79.08%` with cyber-only controls).
2. Click **`Run Judge Demo`** in the top-right header (or load `/?demo=1`).
3. **Talk track:** *"Everything on screen executed live through our production neuro-symbolic pipeline (`src/llm/pipeline.ts`) powered by per-clause NVD 2.0 CVSS 3.1 (all 6 dimensions) + Dynamic CPE verification + fail-closed local ONNX **`Xenova/DeBERTa-v3-base-mnli-fever-anli`**: Gates 1–5 blocked 3/3 false claims, SHA-256 Merkle verification pinpointed a 1-digit mutation (`0.78 → 0.79`), exact Pareto search shifted OC5 scenario exfil risk from `79.08% (SL1)` to `0.64% (SL5)` at `$11.20M/yr` and `4.1%` GPU tax—yielding a **Paired-World Monte Carlo (`N=2,000` shared-prior + Beta-exfil worlds) median risk reduction of `119.6×` (`5th–95th percentile: 74×–197×`)**. On our **untuned, zero-overlap Blind Auto-Generated Evaluation (`n=140`, 50 unseen KEVs + 20 unseen ATT&CK techniques)**, production verification hits **`100.0%` Precision, `77.1%` Recall, `87.1%` F1, and `0.0%` FPR**; on our developer-authored `n=224` Structured Adversarial Stress Suite, Hybrid (`L4`) reaches **`99.3%` Recall / `0.0%` FPR / `99.7%` F1**."*
4. Click **`Apply Optimal SL5 Controls`** to close the drawer and watch the live attack graph collapse to **SL5 (`0.64%`)**.

### `0:20 – 0:50` · Production Neuro-Symbolic 6-Gate Auditor, SQLite FTS5 Search & Human Sign-Off
1. Click the **`6-Gate Auditor`** tab.
2. In the **FTS5 forensic search bar** above `Persisted SQLite ledger`, type **`NVIDIAScape`** (or **`CVE-2025-23266`**) → instant sub-millisecond `FTS5` hit (`AEGIS-REF-SL5-01`), click **`Clear`**.
3. Click **`Red-Team Hallucination Stress`** to watch live production verification block:
   - `G1`: fabricated/off-by-one CVEs, Multi-CVE laundering, concessive laundering (*"...except that it never reaches..."*), unseen epistemic denials, CVSS 3.1 `AV`/`PR`/`UI`/`C`/`I`/`A` exaggerations, dynamic pre-CVE / appositive / participial / lowercase CPE product swaps (`Atlassian Bamboo`, `Cisco ASA`, `gitea`), and unentailed/contradictory claims via local `DeBERTa-v3-base-mnli-fever-anli`—while cleanly accepting true negative-polarity CVSS facts (*"`CVE-2023-20593` is not remotely exploitable"*, *"`CVE-2024-0074` does not lead to information disclosure"*), plain ATT&CK (`T1078` Slurm), incidental & double negations, defender-visibility clauses, and verbatim NVD carve-outs (`CDI`, `Cloud NGFW`).
   - `G2–G5`: wrong-stratum techniques, fail-closed unsupported `APT ↔ CVE` attributions (`APT29 + WinRAR`), impossible reverse graph hops, physically impossible 12h DNS exfiltration of 2T FP8 weights (`~1.80 TiB`), and non-monotonic chains.
4. Sign a claim as **`Analyst Confirmed`** and click **`Finalize Signed Dossier`** — stored inside an atomic SQLite WAL `BEGIN IMMEDIATE` transaction with chained `reviewSha256` + `signedBundleHash`, exportable as **SARIF 2.1.0 / STIX 2.1 / Markdown / JSON**.

### `0:50 – 1:10` · Independent 1-Byte Tamper Proof (`Verify Receipt`)
1. Click **`Verify / Tamper ↗`** to open **`Verify Receipt`**.
2. Click **`Simulate 1-Byte Tamper`** — independent canonical SHA-256 Merkle verification immediately flags the exact modified leaf ID and mismatched root (also reproducible offline via `pnpm verify:receipt <file.json>`).

### `1:10 – 1:45` · Blind Unseen Eval, NLI Ablation & Printable Monograph
1. Click **`Benchmark & NLI Ablation`** to show:
   - **Table 1:** Headline Blind Auto-Generated Unseen KEV & ATT&CK Evaluation (`n=140`, zero overlap, untuned: `100.0%` Precision, `77.1%` Recall, `87.1%` F1, `0.0%` FPR).
   - **Table 2:** Structured Adversarial Stress Suite (`n=224` developer-authored: `L0` → `L1 Regex` → `L2 Symbolic` → `L3 Pure DeBERTa-FEVER-ANLI` → `L4 Production Hybrid: 99.3% Rec / 0.0% FPR / 99.7% F1`) & Adversarial Regression Suite (`n=36`).
   - **Table 3:** Dynamic 68-vector red-team audit (`49/52 = 94.2%`, `0.0%` FPR, explicitly disclosing the **3** external-oracle limits) & Curated Public Advisory Split (`N=18`: `90.0%` Recall, `0.0%` FPR).
2. Click **`Read Paper / PDF`** in the header (opens `GET /monograph`) to show the zero-dependency, print-ready Swiss Monograph with 4 inline vector SVG figures.

---

## Part 2 — Apart Research Submission Form Copy (Ready to Paste)

### Project Title
`AEGIS-SL5: Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Frontier AI Data Centers`

### Short Summary (≤ 280 chars)
`Open-source receipt-backed threat intel & SL5 scenario engine over 1,330 live NVD/EPSS records. Untuned blind unseen KEV/ATT&CK eval (n=140): 100% prec, 77.1% rec, 87.1% F1, 0% FPR; n=224 stress ablation: 99.3% rec, 0% FPR; paired-world Beta MC: 74×–197× OC5 risk reduction.`

### Problem Statement
Frontier AI laboratories defending multi-terabyte model weights against RAND Operational Capacity 5 (OC5) nation-state adversaries cannot rely on unconstrained LLM threat-modeling copilots. Unverified LLMs fabricate or mutate CVE IDs, misattribute vulnerabilities across products or APT groups, exaggerate local flaws into remote RCE or weight exfiltration, launder false clauses across multi-CVE claims, invert claim polarity via subtle epistemic denials, generate physically impossible exfiltration narratives, and output uncalibrated risk estimates.

### Solution & Key Technical Contributions
1. **100% Live Verified SHA-256 Merkle-Sealed Corpus (`1,330` upstream records, `pnpm sync:intel`):** Ingests **170** MITRE ATLAS techniques, **full** MITRE ATT&CK Enterprise STIX 2.1 (**706** techniques & sub-techniques + **178** APTs), **260** AI-DC CISA KEV vulnerabilities, **16/16 live verbatim NIST NVD 2.0** AI-DC CVEs with **16/16 live CVSS 3.1 vectors & CPEs**, and **276 live FIRST.org EPSS** exploit probabilities dated `2026-12-07` (`corpusMerkleRoot = 8fbf167440caca4d0c97d795b45212cfb0ffc8cb08fc1f827376622c4a202504`).
2. **Production Neuro-Symbolic 6-Gate Verification Kernel (`src/llm/pipeline.ts`):** Decomposes multi-clause claims into entity-bound sub-clauses, enforces all **6 NVD CVSS 3.1 dimensions (`AV`/`PR`/`UI`/`C`/`I`/`A`)** and dynamic pre-CVE / appositive / participial / lowercase **CPE product attribution**, combines CVSS-corroborated compositional polarity with **fail-closed sentence-level local ONNX `Xenova/DeBERTa-v3-base-mnli-fever-anli` NLI** (`G1`), fail-closed APT-to-CVE attribution (`G2`), directed graph reachability (`G3`), transfer-bandwidth & compressibility physics (`G4`), chain monotonicity & Bayesian edge posterior bounds (`G5`), and canonical SHA-256 Merkle receipts (`G6`).
3. **Human-Verifiable Transactional Ledger (`SQLite WAL + FTS5`):** Atomic `BEGIN IMMEDIATE` persistence, versioned `schema_migrations`, sub-millisecond SQLite FTS5 forensic search (`GET /api/dossiers/search`), cryptographically chained analyst sign-off, offline receipt verification (`pnpm verify:receipt`), OpenAPI 3.1.0 (`GET /api/openapi.json`), and SARIF 2.1.0 / STIX 2.1 export.
4. **Bayesian Scenario Analysis & Paired-World Beta Monte Carlo Sensitivity (`POST /api/sensitivity`):** Explicitly frames RAND RRA2849-1 (Nevo et al., 2024) priors as scenario assumptions. On a 100K-GPU training twin (`seed=20261205`), Pareto-optimal controls shift OC5 scenario breach risk from `79.08% (SL1)` to `0.64% (SL5)` at `$11.20M/yr` and `4.1%` GPU tax; `N = 2,000` **Paired-World Monte Carlo** draws with stochastic Beta-sampled exfiltration detection yield **median `119.6×`** and **5th–95th percentile `74×–197×`** (max one-way Tornado swing `0.75 pp`).

### Empirical Validation & Honest Limitations (Non-Circular, Explicit Provenance, Zero Spin Metrics)
- **Headline Blind Auto-Generated Unseen KEV & ATT&CK Evaluation (`n=140`, 50 unseen KEVs + 20 unseen ATT&CK techniques, 0 overlap, untuned, SHA-256 `8c3a6fd375c9…`):** **`100.0%` Precision [93.4–100], `77.1%` Recall [66.0–85.4], `87.1%` F1, `0.0%` FPR [0–5.2]** (`70/70` true accepted; residual misses concentrate on un-enriched KEV entries lacking NVD CVSS/CPE arrays).
- **Structured Adversarial Stress Suite (`n=224`, developer-authored, SHA-256 `2465427c5845…`):** `L1 Flat Regex` (`7.9%` Rec, `16.7%` FPR) → `L3 Pure Local DeBERTa-FEVER-ANLI` (`76.3%` Rec, `0.0%` FPR, `86.6%` F1) → `L2 Symbolic + CVSS/CPE` (`94.1%` Rec, `0.0%` FPR, `96.9%` F1) → **`L4 Production Hybrid` (`99.3%` Rec [96.4–99.9], `100.0%` Prec, `0.0%` FPR [0–5.1], `99.7%` F1)** (`1` residual FN: `V10-ATTR-183`, `0` FPs).
- **Adversarial Regression Suite (`n=36`, tracks prior failure modes):** **`100.0%` Precision, `95.8%` Recall, `97.9%` F1, `0.0%` FPR**.
- **68-Vector Red-Team Dynamic Gate-Subset Ablation & Curated Public Advisory Split (`N=18`):** Red-team recall climbs live `0.0% (L0)` → `13.5% (L1)` → `34.6% (L2)` → **`94.2% [84.4–98.0%] (L3 V12, F1 97.0%, 0.0% FPR)`** (`3` disclosed external-oracle limits). Curated Public Advisory Split (`N=18`): **`100.0%` Precision, `90.0%` Recall, `94.7%` F1, `0.0%` FPR** vs. `25.0%` FPR for flat regex.

### Reproducibility Commands
```bash
pnpm install --frozen-lockfile
pnpm run reproduce:paper      # Emits single source of truth -> paper/results.json & paper/generated-tables.md
pnpm run build:paper-html     # Compiles offline submission/AEGIS-SL5-Monograph.html (4 inline SVGs, 0 ext deps)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```
