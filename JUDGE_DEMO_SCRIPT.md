# AEGIS-SL5 — Judge Demo Script (90–120 Seconds) & Apart Research Submission Copy

> **Target Audience:** Apart Research × Security Level 5 (SL5) Judging Panel  
> **Live App URL (local):** `http://127.0.0.1:3085` (Zero API keys required; seeded intact reference dossier on clean boot)  
> **Printable Monograph URL:** `http://127.0.0.1:3085/monograph` (or offline [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html))  
> **Single Source of Truth:** All figures match [paper/results.json](./paper/results.json) verbatim (`N=10,000, seed=20261205`).

---

## Part 1 — Second-by-Second Live Judge Walkthrough (105s)

### `0:00 – 0:20` · Opening Hook & 1-Click Live Proof (`Run Judge Demo`)
1. Open `http://127.0.0.1:3085` (**Attack Graph Ops** on the 100K-GPU Frontier Training Supercluster under **RAND OC5**, showing `SL1 (28.1)` and `P(Exfil) = 79.57%` with cyber-only controls).
2. Click **`Run Judge Demo`** in the top-right header (or load `/?demo=1`).
3. **Talk track:** *"Everything on screen just executed live in under 300ms with zero mocks and zero hardcoded baselines: Gates 1–5 blocked 3/3 false claims, SHA-256 Merkle verification pinpointed a 1-digit mutation (`0.78 → 0.79`), exact Pareto search collapsed OC5 scenario exfil risk **82×** from `79.57% (SL1)` to `0.97% (SL5)` at `$10.00M/yr` and `2.2%` GPU tax (robust across ±50% Tornado prior sensitivity), our dynamic 68-vector red-team audit reached **92.3% recall / 96.0% F1 / 0.0% FPR**, and our strictly held-out 18-claim external advisory split reached **80.0% recall / 88.9% F1 / 0.0% FPR** vs. `25.0%` FPR for flat regex."*
4. Click **`Apply Optimal SL5 Controls`** to close the drawer and watch the live attack graph collapse to **SL5 (`0.97%`)**.

### `0:20 – 0:50` · Evidence-Anchored 6-Gate Auditor, SQLite FTS5 Search & Human Sign-Off
1. Click the **`6-Gate Auditor`** tab.
2. In the **FTS5 forensic search bar** above `Persisted SQLite ledger`, type **`NVIDIAScape`** (or **`CVE-2025-23266`**) → instant sub-millisecond `FTS5` hit (`AEGIS-REF-SL5-01`), click **`Clear`**.
3. Click **`Red-Team Hallucination Stress`** to watch live 6-Gate verification block:
   - `G1`: fabricated/off-by-one CVEs, clause-scoped polarity inversions (*"poses no risk of escaping"*), and ungrounded nonsense (*"quantum teleporters"*)—while passing genuine full-ATT&CK techniques (`T1110`, `T1557`, `T1098`, `T1021.001`) and defender-visibility negations (*"...that EDR cannot observe"*).
   - `G2`: wrong-stratum technique misapplications and live STIX `APT ↔ TTP` mismatches.
   - `G3`: impossible reverse graph hops (`n_model_weights → n_vendor_supply`).
   - `G4`: physically impossible 12h DNS exfiltration of 2T FP8 weights (`~1.80 TiB`) and `> 2:1` lossless compression claims.
   - `G5`: non-monotonic chains & fabricated priors diverging `> ±0.25` from the Bayesian edge posterior band.
4. Sign a claim as **`Analyst Confirmed`** and click **`Finalize Signed Dossier`** — stored inside an atomic SQLite WAL `BEGIN IMMEDIATE` transaction with chained `reviewSha256` + `signedBundleHash`, exportable as **SARIF 2.1.0 / STIX 2.1 / Markdown / JSON**.

### `0:50 – 1:10` · Independent 1-Byte Tamper Proof (`Verify Receipt`)
1. Click **`Verify / Tamper ↗`** to open **`Verify Receipt`**.
2. Click **`Simulate 1-Byte Tamper`** — independent canonical SHA-256 Merkle verification immediately flags the exact modified leaf ID and mismatched root (also reproducible offline via `pnpm verify:receipt <file.json>`).

### `1:10 – 1:45` · Non-Circular Evaluation, Honest Limits & Printable Monograph
1. Click **`24-Scn Ablation`** to show:
   - **Figures 1–3 & Table 1:** Non-circular Precision / Recall / F1 / FPR with Wilson 95% CIs and clean 1-to-1 G1–G5 gate attribution.
   - **Table 3 (Dynamic L0–L3 Gate-Subset Ablation & Held-Out External Audit):** Zero hardcoded snapshots; explicit disclosure of the **4 external-oracle limits** (`RT-SR-01`, `RT-SR-04`, `RT-SR-05`, `RT-SR-06`) and held-out paraphrase edge case (`EXT-HO-12`).
2. Click **`Read Paper / PDF`** in the header (opens `GET /monograph`) to show the zero-dependency, print-ready Swiss Monograph with 4 inline vector SVG figures (including Held-Out Dynamic Ablation and Tornado ±50% Prior Sensitivity).

---

## Part 2 — Apart Research Submission Form Copy (Ready to Paste)

### Project Title
`AEGIS-SL5: Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Frontier AI Data Centers`

### Short Summary (≤ 280 chars)
`Open-source receipt-backed threat intel & SL5 scenario engine. Audits claims via 6 deterministic gates over 1,330 live Merkle-sealed MITRE/CISA/NVD records: 92.3% red-team recall (0% FPR, F1 96%), 88.9% held-out real-advisory F1 (0% FPR), and 82× OC5 scenario risk reduction.`

### Problem Statement
Frontier AI laboratories defending multi-terabyte model weights against RAND Operational Capacity 5 (OC5) nation-state adversaries cannot rely on unconstrained LLM threat-modeling copilots. Unverified LLMs fabricate or mutate CVE IDs, misapply valid MITRE techniques across incompatible infrastructure strata, invert claim polarity, generate physically impossible exfiltration narratives, and output uncalibrated risk estimates.

### Solution & Key Technical Contributions
1. **Complete Live SHA-256 Merkle-Sealed Corpus (`1,330` upstream records, `pnpm sync:intel`):** Ingests **170** MITRE ATLAS techniques, the **full** MITRE ATT&CK Enterprise STIX 2.1 taxonomy (**706** active techniques & sub-techniques + **178** intrusion-set groups—zero ID whitelist truncation), **260** AI-DC CISA KEV records, and **16** AI-DC CVEs populated with verbatim **NIST NVD 2.0** / **CISA KEV** English descriptions (`corpusMerkleRoot = 92b857db02960b846eebcd58cd0b82cb7d822a27de0c850cd31155614ab8abce`).
2. **6-Gate Deterministic Verification Kernel (G1–G6):** Audits every atomic claim (deterministic BM25 or on-demand BYOK 2026 frontier LLMs: Claude Opus/Sonnet 5.5, GPT-6.2, Gemini 4) via clause-scoped polarity & substantive entity/mechanism grounding (`G1`), MITRE stratum & live STIX APT-TTP alignment (`G2`), directed graph reachability (`G3`), bandwidth & lossless-compressibility physics (`G4`), chain monotonicity & Bayesian edge posterior bounds (`G5`), and canonical SHA-256 Merkle receipts (`G6`).
3. **Human-Verifiable Transactional Ledger (`SQLite WAL + FTS5`):** Atomic `BEGIN IMMEDIATE` persistence, versioned `schema_migrations`, sub-millisecond SQLite FTS5 forensic search (`GET /api/dossiers/search`), cryptographically chained analyst sign-off, offline receipt verification (`pnpm verify:receipt`), OpenAPI 3.1.0 (`GET /api/openapi.json`), and SARIF 2.1.0 / STIX 2.1 export.
4. **Bayesian Scenario Analysis & Tornado ±50% Prior Sensitivity (`POST /api/sensitivity`):** Explicitly treats RAND RRA2849-1 (Nevo et al., 2024) priors as scenario assumptions. On a 100K-GPU training twin (`N=10,000, seed=20261205`), Pareto-optimal controls reduce OC5 scenario breach risk **82×** (`79.57% SL1 → 0.97% SL5` at `$10.00M/yr`, `2.2%` GPU tax), remaining tightly bounded in `0.59%–1.44%` across ±50% control prior perturbations.

### Empirical Validation & Honest Limitations (Non-Circular, Zero Hardcoded Baselines)
- **36-Claim External Public Advisory Eval (Strictly Held-Out `N=18`):** Flat regex (`L1`) suffers **25.0% FPR** on valid defender-visibility negations (`"...that EDR cannot observe"`), whereas V9 achieves **100.0% Precision, 80.0% Recall, 88.9% F1, 0.0% FPR**, transparently disclosing 2 misses (`EXT-HO-12` multi-word paraphrase & `EXT-HO-18` CPE version-range limit).
- **68-Vector Red-Team Dynamic Gate-Subset Ablation:** Recall climbs live from `0.0% (L0)` → `13.5% (L1 Regex)` → `32.7% (L2 Corpus+Taxon+Topo)` → **`92.3% [81.8–97.0%] (L3 V9, F1 96.0%, 0.0% FPR)`**, explicitly disclosing **4 external-oracle limits (`7.7%`)** (`RT-SR-01`, `RT-SR-04`, `RT-SR-05`, `RT-SR-06`).
- **24-Scenario Structural Ablation:** `100.0% Precision / 100.0% Recall / 100.0% F1 / 0.0% FPR` vs. `L2` RAG+ID (`20.0% Recall / 33.3% F1`), with clean 1-to-1 gate attribution across all 7 violation classes.

### Reproducibility Commands
```bash
pnpm install --frozen-lockfile
pnpm run reproduce:paper      # Emits single source of truth -> paper/results.json & paper/generated-tables.md
pnpm run build:paper-html     # Compiles offline submission/AEGIS-SL5-Monograph.html (4 inline SVGs, 0 ext deps)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```
