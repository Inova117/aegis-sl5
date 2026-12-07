# AEGIS-SL5 — Technical Engineering & Evaluation Report

**Status:** Reconciled Single-Source-of-Truth Edition (V9)  
**Canonical Research Paper:** [PAPER.md](./PAPER.md) · **Printable Monograph:** [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) (`GET /monograph`)  
**Single Source of Truth Data:** [paper/results.json](./paper/results.json) & [paper/generated-tables.md](./paper/generated-tables.md)  
**Verified Live Corpus Merkle Root:** `92b857db02960b846eebcd58cd0b82cb7d822a27de0c850cd31155614ab8abce` (**1,330 live upstream records**, synced `2026-12-07T20:02:26.975Z`)

---

## 1. Key Reconciled Results (Programmatically Derived from `paper/results.json`)

Every number in this report matches `paper/results.json`, `PAPER.md`, `README.md`, `JUDGE_DEMO_SCRIPT.md`, and the live UI (`N=10,000, seed=20261205`) with zero circular metrics and zero hardcoded baselines.

| Benchmark / Analysis Suite | Key Metric (AEGIS-SL5 V9 Full 6-Gate) | Baseline Comparison (Dynamic) |
|---|---|---|
| **24-Scenario Structural Ablation** | **100.0% Precision [72.3–100] · 100.0% Recall [72.3–100] · 100.0% F1 · 0.0% FPR** | L2 BM25 RAG + ID: `20.0% Recall`, `33.3% F1` |
| **68-Vector Red-Team Suite (Dynamic L0–L3)** | **100.0% Precision [92.6–100] · 92.3% Recall [81.8–97.0] · 96.0% F1 · 0.0% FPR** (`48/52` caught) | L1 Regex-Only: `13.5% Recall`, `23.7% F1`; L2 Corpus+Taxon+Topo: `32.7% Recall`, `49.3% F1` |
| **36-Claim External Advisories — Held-Out (`N=18`)** | **100.0% Precision [67.6–100] · 80.0% Recall [49.0–94.3] · 88.9% F1 · 0.0% FPR** | L1 Regex-Only: `20.0% Recall`, `28.6% F1`, **`25.0%` FPR** |
| **36-Claim External Advisories — Dev (`N=18`)** | **100.0% Precision [70.1–100] · 90.0% Recall [59.6–98.2] · 94.7% F1 · 0.0% FPR** | L1 Regex-Only: `20.0% Recall`, `30.8% F1`, **`12.5%` FPR** |
| **100K-GPU OC5 Bayesian Scenario Model** | **0.97% [0.8–1.2%] (`SL5`)** at `$10.00M/yr`, `2.2% GPU` (**82× reduction**) | Cyber-only SL3 baseline: `79.57% [78.8–80.3%] (SL1)` |
| **Tornado ±50% Prior Sensitivity (`N=10,000`)** | SL5 breach probability bounded in **`0.59%–1.44%`** (max swing `0.84 pp`) | Proves portfolio decision robustness under prior uncertainty |

---

## 2. Architectural & Scientific Upgrades Implemented

1. **Full Live MITRE ATT&CK Enterprise STIX 2.1 + Verbatim NVD 2.0 / CISA KEV Corpus (`src/intel/sync/`):** Removed the legacy ~90-ID ATT&CK whitelist (`CORE_ATTACK_TECHNIQUE_IDS`). Syncing now ingests all **706** active ATT&CK Enterprise techniques & sub-techniques and all **178** active intrusion-set groups alongside **170** MITRE ATLAS techniques, **260** AI-DC CISA KEV records, and **16** AI-DC CVEs populated with verbatim NVD 2.0 / CISA KEV English descriptions. Real ATT&CK techniques such as `T1110`, `T1557`, `T1098`, and `T1021.001` verify cleanly.
2. **Clause-Scoped Semantic Polarity & Entity Grounding in G1 (`src/verifier/gates/g1Semantic.ts`):** Splits claims into clauses to scope exploitability negations (*"poses no risk of escaping"*, *"is not exploitable for"*) while preserving true claims containing defender-visibility negations (*"...that EDR cannot observe"*). Strips citation IDs and generic infrastructure scaffolding tokens to catch out-of-domain nonsense (*"turns H100 hosts into quantum teleporters"*) with 0% mechanism overlap.
3. **Elimination of Circular Metrics & Hardcoded Baselines:** Removed circular Brier-0-on-reject scoring, invented `0.15/0.45/0.7` targets, and the hardcoded `V5_PRE_HARDENING_BASELINE` snapshot. Replaced with standard **Precision, Recall, F1, FPR, FNR, Wilson 95% CIs**, and live dynamic **L0 → L1 → L2 → L3** gate-subset ablations.
4. **External Real-World Evaluation Dataset (`data/external-advisories-eval.json`):** 36 natural claims sourced from real NVD/CISA/MITRE advisories partitioned strictly into `external_advisory_dev` (`N=18`) and `held_out_eval` (`N=18`) with zero self-describing strawman text.
5. **Bayesian Scenario & Tornado Sensitivity Analysis (`src/engine/sensitivity.ts`):** Explicitly frames RAND RRA2849-1 (Nevo et al., 2024) transition priors and control log-odds deltas as scenario assumptions and quantifies `±50%` control prior and `±25%` edge prior swings via `POST /api/sensitivity`.
6. **Production Storage, Contracts & On-Demand Level 4 BYOK Harness:** Transactional SQLite WAL (`BEGIN IMMEDIATE`, `schema_migrations`, live FTS5 search at `GET /api/dossiers/search`), OpenAPI 3.1.0 (`GET /api/openapi.json`), live monograph serving (`GET /monograph`), and current 2026 frontier BYOK presets (`anthropic/claude-opus-5-5`, `anthropic/claude-sonnet-5-5`, `openai/gpt-6.2`, `google/gemini-4`) clearly labeled as on-demand (not pre-executed without API keys).

---

## 3. Reproducibility & Verification Commands

```bash
pnpm install --frozen-lockfile
pnpm run reproduce:paper
pnpm run build:paper-html
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```
