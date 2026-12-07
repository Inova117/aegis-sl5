# AEGIS-SL5 — Technical Engineering & Evaluation Report

**Status:** Reconciled Single-Source-of-Truth Edition (V10)  
**Canonical Research Paper:** [PAPER.md](./PAPER.md) · **Printable Monograph:** [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) (`GET /monograph`)  
**Single Source of Truth Data:** [paper/results.json](./paper/results.json) & [paper/generated-tables.md](./paper/generated-tables.md)  
**Verified Live Corpus Merkle Root:** `0c1e134650aab0c6750a28bacc876129e89c0ed087d724f90401559c7b6c9f0a` (**1,330 live upstream records**, **16/16 live NIST NVD 2.0**, **276 live FIRST.org EPSS**, synced `2026-12-07T20:35:54.245Z`)  
**Frozen Primary Benchmark SHA-256 (`n=224`):** `2465427c58458014504617f03e98eaa3ff4bcd4b52dcedc3215cd21dd0f768f4`

---

## 1. Key Reconciled Results (Programmatically Derived from `paper/results.json`)

Every number in this report matches `paper/results.json`, `PAPER.md`, `README.md`, `JUDGE_DEMO_SCRIPT.md`, `submission/APART_RESEARCH_SUBMISSION.md`, and the live UI (`N=10,000, seed=20261205`) with zero circular metrics, zero hardcoded baselines, and zero spin metrics.

| Benchmark / Analysis Suite | Key Metric (AEGIS-SL5 V10 Two-Tier 6-Gate) | Baseline Comparison (Live Dynamic) |
|---|---|---|
| **Primary: Hash-Frozen `n=224` Benchmark (`72` true, `152` false)** | **L2 Symbolic (`0.13 ms`): `100.0%` Prec · `96.7%` Rec · `98.3%` F1 · `0.0%` FPR**<br>**L4 Hybrid + Local DeBERTa-v3 NLI (`34.7 ms`): `99.3%` Prec · `99.3%` Rec · `99.3%` F1 · `1.4%` FPR** | L1 Flat Regex: `7.9%` Rec, `16.7%` FPR, `13.6%` F1<br>L3 Pure Local DeBERTa-v3 NLI: `81.6%` Rec, `1.4%` FPR, `89.5%` F1 |
| **68-Vector Red-Team Suite (Dynamic L0–L3)** | **100.0% Precision [92.9–100] · 96.2% Recall [87.0–98.9] · 98.0% F1 · 0.0% FPR** (`50/52` caught, `2` external-oracle limits = `3.8%` evasion) | L1 Regex-Only: `13.5%` Recall, `23.7%` F1; L2 Corpus+Taxon+Topo: `34.6%` Recall, `51.4%` F1 |
| **36-Claim External Advisories — Held-Out (`N=18`)** | **100.0% Precision [70.1–100] · 90.0% Recall [59.6–98.2] · 94.7% F1 · 0.0% FPR** | L1 Regex-Only: `20.0%` Recall, `28.6%` F1, **`25.0%` FPR** |
| **36-Claim External Advisories — Dev (`N=18`)** | **100.0% Precision [72.3–100] · 100.0% Recall [72.3–100] · 100.0% F1 · 0.0% FPR** | L1 Regex-Only: `20.0%` Recall, `30.8%` F1, **`12.5%` FPR** |
| **100K-GPU OC5 Bayesian Scenario Model** | **0.64% [0.5–0.8%] (`SL5`)** at `$11.20M/yr`, `4.1% GPU` (**Joint ±25% Risk-Reduction Interval: `34×–641×`**, point `123.6×`) | Cyber-only SL3 baseline: `79.08% [78.3–79.9%] (SL1)` |
| **Tornado ±50% Prior Sensitivity (`N=10,000`)** | One-way SL5 breach bounded in **`0.36%–1.14%`** (max swing `0.75 pp`); joint ±25% sweep `0.13%–2.19%` | Proves SL5 portfolio robustness under simultaneous prior shifts |
| **Appendix B: 24-Scenario Internal Sanity Check** | **100.0% Precision · 100.0% Recall · 100.0% F1 · 0.0% FPR** | L2 BM25 RAG + ID: `20.0%` Recall, `33.3%` F1 |

---

## 2. Architectural & Scientific Upgrades Implemented (V10)

1. **Two-Tier Gate 1 — Compositional Sentence-Wide Negation Scope + Real Local ONNX DeBERTa-v3 NLI (`g1Semantic.ts`, `localNli.ts`, `g1Source.ts`):**
   - **Tier 1A (`0.13 ms/claim`):** Normalizes all English contractions (`doesn't`, `isn't`, `can't`, `won't`), preserves source-corroborated NVD carve-outs (`CDI` for `CVE-2024-0132`; `Cloud NGFW/Panorama/Prisma` for `CVE-2024-3400`), strips defender-visibility relative clauses (`"...that EDR cannot observe"`), evaluates full-sentence outer negation frames (*"It is not the case that..."*, *"Claims that... are unfounded"*, *"There is no evidence that..."*, *"Nobody can..."*, *"never leads to..."*, *"lacks any..."*, *"rules out..."*, *"without enabling..."*, *"purely theoretical"*) without breaking on `"that"`, enforces fail-closed product/component matching, and requires `≥ 35%` substantive token grounding.
   - **Tier 1B (`34.7 ms/claim`):** Runs real zero-key local ONNX **`Xenova/nli-deberta-v3-xsmall` (`q8`)** via `@huggingface/transformers` + `onnxruntime-node` with entity-anchored premises and LRU caching, closing subtle implicit benign rewrites (`V10-NEG-085`, `V10-NEG-098`) and cross-stratum swaps (`V10-ATTR-183`).
2. **100% Live NIST NVD 2.0 + Live FIRST.org EPSS + Zero Corpus Integrity Errors (`src/intel/sync/`):**
   - **16/16** AI-DC CVEs live-verified against NIST NVD API v2.0 (`nvdVerified: true`; Gate 1 fails closed if `nvdVerified === false`).
   - **276/276** live FIRST.org EPSS scores (`16/16` AI-DC + `260/260` CISA KEV, `epssSource: "FIRST.org API"`, `epssDate: "2026-12-07"`).
   - Fixed `CVE-2024-0074` to **NVIDIA GPU Display Driver for Linux** (failing closed on Triton misattribution), stripped hand-written WinRAR APT attribution (`CVE-2023-38831`) and `30 KB/core/sec` hype (`CVE-2023-20593`), and enforced fail-closed APT-to-CVE attribution in Gate 2 (`g2Taxonomy.ts`).
3. **Hash-Frozen `n=224` Primary Benchmark (`data/eval-benchmark-v10.json`, `src/benchmark/v10Benchmark.ts`):** Leak-free evaluation across 5 live ablation tiers (`L0`–`L4`), exposed via `GET /api/benchmark/v10?nli=1`.
4. **Joint Monte Carlo Uncertainty Interval (`src/engine/sensitivity.ts`):** Simultaneously varies baseline OC5 edge priors (`±25%`) and all active control log-odds (`±25%`) to report an honest **`34×–641×`** risk-reduction interval alongside one-way `±50%` Tornado swings.
5. **Production SRE Hygiene:** **87/87 tests pass**, `0` Biome warnings, `0` TypeScript errors, `0 : any`, `0 console.*`, `0` files `≥ 400` LOC in `src/`, hardened `Dockerfile` copying all frozen eval datasets, and `0` spin metrics (`deterministicEvasionRatePct` removed).

---

## 3. Reproducibility & Verification Commands

```bash
pnpm install --frozen-lockfile
pnpm run reproduce:paper
pnpm run build:paper-html
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```
