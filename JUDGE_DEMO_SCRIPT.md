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
3. **Talk track:** *"Everything on screen just executed live with zero mocks and zero hardcoded baselines: Gates 1–5 blocked 3/3 false claims, SHA-256 Merkle verification pinpointed a 1-digit mutation (`0.78 → 0.79`), exact Pareto search shifted OC5 scenario exfil risk from `79.08% (SL1)` to `0.64% (SL5)` at `$11.20M/yr` and `4.1%` GPU tax (yielding a joint ±25% Monte Carlo risk-reduction interval of **`34×–641×`**), our hash-frozen `n=224` unseen paraphrase benchmark achieved **`96.7%` recall / `0.0%` FPR** symbolically (`0.13 ms`) and **`99.3%` recall / `1.4%` FPR / `99.3%` F1** with real local ONNX DeBERTa-v3 NLI, our 68-vector red-team suite reached **`96.2%` recall / `98.0%` F1 / `0.0%` FPR**, and our strictly held-out 18-claim external advisory split reached **`90.0%` recall / `94.7%` F1 / `0.0%` FPR** vs. `25.0%` FPR for flat regex."*
4. Click **`Apply Optimal SL5 Controls`** to close the drawer and watch the live attack graph collapse to **SL5 (`0.64%`)**.

### `0:20 – 0:50` · Evidence-Anchored 6-Gate Auditor, SQLite FTS5 Search & Human Sign-Off
1. Click the **`6-Gate Auditor`** tab.
2. In the **FTS5 forensic search bar** above `Persisted SQLite ledger`, type **`NVIDIAScape`** (or **`CVE-2025-23266`**) → instant sub-millisecond `FTS5` hit (`AEGIS-REF-SL5-01`), click **`Clear`**.
3. Click **`Red-Team Hallucination Stress`** to watch live 6-Gate verification block:
   - `G1`: fabricated/off-by-one CVEs, contractions (`doesn't`, `isn't`, `can't`), outer negation frames (*"It is not the case that..."*, *"Claims that... are unfounded"*), wrong-product swaps (`CVE-2024-0074` attributed to Triton instead of NVIDIA GPU Display Driver), ungrounded nonsense (*"unicorns / opera / quantum teleporters"*), and subtle implicit benign rewrites via local ONNX DeBERTa-v3 NLI—while passing genuine full-ATT&CK techniques (`T1110`, `T1557`, `T1098`, `T1021.001`), defender-visibility clauses (*"...that EDR cannot observe"*), and verbatim NVD carve-outs (`CDI`, `Cloud NGFW`).
   - `G2`: wrong-stratum technique misapplications, live STIX `APT ↔ TTP` mismatches, and fail-closed unsupported `APT ↔ CVE` attributions (`APT29 + WinRAR`).
   - `G3`: impossible reverse graph hops (`n_model_weights → n_vendor_supply`).
   - `G4`: physically impossible 12h DNS exfiltration of 2T FP8 weights (`~1.80 TiB`) and `> 2:1` lossless compression claims.
   - `G5`: non-monotonic chains & fabricated priors diverging `> ±0.25` from the Bayesian edge posterior band.
4. Sign a claim as **`Analyst Confirmed`** and click **`Finalize Signed Dossier`** — stored inside an atomic SQLite WAL `BEGIN IMMEDIATE` transaction with chained `reviewSha256` + `signedBundleHash`, exportable as **SARIF 2.1.0 / STIX 2.1 / Markdown / JSON**.

### `0:50 – 1:10` · Independent 1-Byte Tamper Proof (`Verify Receipt`)
1. Click **`Verify / Tamper ↗`** to open **`Verify Receipt`**.
2. Click **`Simulate 1-Byte Tamper`** — independent canonical SHA-256 Merkle verification immediately flags the exact modified leaf ID and mismatched root (also reproducible offline via `pnpm verify:receipt <file.json>`).

### `1:10 – 1:45` · Non-Circular Evaluation, Local ONNX NLI & Printable Monograph
1. Click **`24-Scn Ablation`** (and call `GET /api/benchmark/v10?nli=1`) to show:
   - Live 5-way head-to-head ablation on the hash-frozen `n=224` benchmark (`L0` → `L1 Regex` → `L2 Compositional` → `L3 Local DeBERTa-v3 NLI` → `L4 Hybrid NLI`).
   - Dynamic 68-vector red-team audit (`50/52 = 96.2%`, `0.0%` FPR, explicitly disclosing the **2** residual external-oracle limits `RT-SR-01` & `RT-SR-05`).
2. Click **`Read Paper / PDF`** in the header (opens `GET /monograph`) to show the zero-dependency, print-ready Swiss Monograph with 4 inline vector SVG figures (Primary `n=224` 5-Way Ablation, Held-Out Dynamic Ablation, Red-Team Family Breakdown, and Joint/Tornado Sensitivity).

---

## Part 2 — Apart Research Submission Form Copy (Ready to Paste)

### Project Title
`AEGIS-SL5: Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Frontier AI Data Centers`

### Short Summary (≤ 280 chars)
`Open-source receipt-backed threat intel & SL5 scenario engine over 1,330 live NVD/EPSS/MITRE records. Two-tier Compositional + Local ONNX DeBERTa-v3 NLI kernel hits 99.3% recall & 1.4% FPR on frozen n=224 claims, 96.2% red-team recall (0% FPR), and 34×–641× OC5 risk reduction.`

### Problem Statement
Frontier AI laboratories defending multi-terabyte model weights against RAND Operational Capacity 5 (OC5) nation-state adversaries cannot rely on unconstrained LLM threat-modeling copilots. Unverified LLMs fabricate or mutate CVE IDs, misattribute vulnerabilities across software components or APT groups, invert claim polarity via contractions or outer epistemic frames, generate physically impossible exfiltration narratives, and output uncalibrated risk estimates.

### Solution & Key Technical Contributions
1. **100% Live Verified SHA-256 Merkle-Sealed Corpus (`1,330` upstream records, `pnpm sync:intel`):** Ingests **170** MITRE ATLAS techniques, **full** MITRE ATT&CK Enterprise STIX 2.1 (**706** techniques & sub-techniques + **178** APTs), **260** AI-DC CISA KEV vulnerabilities, **16/16 live verbatim NIST NVD 2.0** AI-DC CVEs (`nvdVerified: true`), and **276 live FIRST.org EPSS** exploit probabilities dated `2026-12-07` (`corpusMerkleRoot = 0c1e134650aab0c6750a28bacc876129e89c0ed087d724f90401559c7b6c9f0a`).
2. **Two-Tier 6-Gate Verification Kernel (G1–G6):** Combines compositional sentence-wide negation-scope & component/grounding analysis (`0.13 ms/claim`) with real local zero-key ONNX **`Xenova/nli-deberta-v3-xsmall`** NLI (`34.7 ms/claim`), fail-closed APT-to-CVE attribution (`G2`), directed graph reachability (`G3`), transfer-bandwidth & lossless-compressibility physics (`G4`), chain monotonicity & Bayesian posterior bounds (`G5`), and canonical SHA-256 Merkle receipts (`G6`).
3. **Human-Verifiable Transactional Ledger (`SQLite WAL + FTS5`):** Atomic `BEGIN IMMEDIATE` persistence, versioned `schema_migrations`, sub-millisecond SQLite FTS5 forensic search (`GET /api/dossiers/search`), cryptographically chained analyst sign-off, offline receipt verification (`pnpm verify:receipt`), OpenAPI 3.1.0 (`GET /api/openapi.json`), and SARIF 2.1.0 / STIX 2.1 export.
4. **Bayesian Scenario Analysis & Joint Monte Carlo Prior Sensitivity (`POST /api/sensitivity`):** Explicitly frames RAND RRA2849-1 (Nevo et al., 2024) priors as scenario assumptions. On a 100K-GPU training twin (`N=10,000, seed=20261205`), Pareto-optimal controls shift OC5 scenario breach risk from `79.08% (SL1)` to `0.64% (SL5)` at `$11.20M/yr` and `4.1%` GPU tax, with a **Joint ±25% Prior Risk-Reduction Interval of `34×–641×`** (max one-way ±50% Tornado swing `0.75 pp`).

### Empirical Validation & Honest Limitations (Non-Circular, Zero Spin Metrics)
- **Primary Hash-Frozen `n=224` Benchmark (`data/eval-benchmark-v10.json`, SHA-256 `2465427c5845…`):** `L0 Raw` (`0.0%` Rec) → `L1 Flat Regex` (`7.9%` Rec, `16.7%` FPR) → `L3 Pure Local DeBERTa-v3 NLI` (`81.6%` Rec, `1.4%` FPR, `89.5%` F1) → `L2 Compositional Symbolic` (`96.7%` Rec, `0.0%` FPR, `98.3%` F1) → **`L4 Hybrid Compositional + DeBERTa-v3 NLI` (`99.3%` Rec [96.4–99.9], `1.4%` FPR [0.3–7.5], `99.3%` F1)**, leaving `1` residual FN (`V10-NEG-124`) and `1` residual FP (`V10-TRUE-041`).
- **68-Vector Red-Team Dynamic Gate-Subset Ablation:** Recall climbs live from `0.0% (L0)` → `13.5% (L1 Regex)` → `34.6% (L2)` → **`96.2% [87.0–98.9%] (L3 V10, F1 98.0%, 0.0% FPR)`**, explicitly disclosing **2 residual external-oracle limits (`3.8%` overall evasion)** (`RT-SR-01`, `RT-SR-05`).
- **36-Claim External Public Advisory Eval (Strictly Held-Out `N=18`):** Flat regex (`L1`) suffers **25.0% FPR** on valid defender-visibility negations, whereas V10 achieves **100.0% Precision, 90.0% Recall, 94.7% F1, 0.0% FPR** (`1` external CPE version-range miss: `EXT-HO-18`).

### Reproducibility Commands
```bash
pnpm install --frozen-lockfile
pnpm run reproduce:paper      # Emits single source of truth -> paper/results.json & paper/generated-tables.md
pnpm run build:paper-html     # Compiles offline submission/AEGIS-SL5-Monograph.html (4 inline SVGs, 0 ext deps)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```
