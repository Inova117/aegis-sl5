# AEGIS-SL5 — Technical Engineering & Evaluation Report

**Status:** Reconciled Single-Source-of-Truth Edition (V11)  
**Canonical Research Paper:** [PAPER.md](./PAPER.md) · **Printable Monograph:** [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) (`GET /monograph`)  
**Single Source of Truth Data:** [paper/results.json](./paper/results.json) & [paper/generated-tables.md](./paper/generated-tables.md)  
**Verified Live Corpus Merkle Root:** `8fbf167440caca4d0c97d795b45212cfb0ffc8cb08fc1f827376622c4a202504` (**1,330 live upstream records**, **16/16 live NIST NVD 2.0 + CVSS 3.1 vectors**, **276 live FIRST.org EPSS**, synced `2026-12-07T21:25:02.867Z`)  
**Production Local NLI Model:** `Xenova/DeBERTa-v3-base-mnli-fever-anli (q8 ONNX)` (wired live into `src/llm/pipeline.ts`)

---

## 1. Key Reconciled Results (Programmatically Derived from `paper/results.json`)

Every number below matches `paper/results.json`, `PAPER.md`, `README.md`, `JUDGE_DEMO_SCRIPT.md`, `submission/APART_RESEARCH_SUBMISSION.md`, and the live UI (`N=10,000, seed=20261205`) with zero circular metrics, zero hardcoded baselines, and zero spin metrics. *(The 24-scenario internal structural sanity check is demoted to Appendix B of [PAPER.md](./PAPER.md).)*

| Primary Benchmark / Analysis Suite | Key Metric (AEGIS-SL5 V11 Production Hybrid) | Baseline Comparison (Live Dynamic) |
|---|---|---|
| **Structured Stress & Paraphrase Ablation (`n=224`, developer-constructed)** | **L2 Symbolic + CVSS/CPE (`0.15 ms`): `100.0%` Prec · `94.7%` Rec · `97.3%` F1 · `0.0%` FPR**<br>**L4 Production Hybrid + DeBERTa-FEVER-ANLI (`93.5 ms`): `99.3%` Prec · `98.7%` Rec · `99.0%` F1 · `1.4%` FPR** | L1 Flat Regex: `7.9%` Rec, `16.7%` FPR, `13.6%` F1<br>L3 Pure Local DeBERTa-FEVER-ANLI: `73.7%` Rec, `1.4%` FPR, `84.5%` F1 |
| **Production Generalization Probe Suite (`n=36`, live via `src/llm/pipeline.ts`)** | **100.0% Precision [86.2–100] · 100.0% Recall [86.2–100] · 100.0% F1 · 0.0% FPR [0–24.3]** | Covers plain ATT&CK (`T1078` Slurm), incidental & double negations, unseen epistemic denials, CVSS `AV`/`PR`/`C`/`I`, & dynamic CPE swaps |
| **68-Vector Red-Team Suite (Dynamic L0–L3)** | **100.0% Precision [92.7–100] · 94.2% Recall [84.4–98.0] · 97.0% F1 · 0.0% FPR** (`49/52` caught; `3` external-oracle limits = `5.8%` evasion) | L1 Regex-Only: `13.5%` Recall, `23.7%` F1; L2 Corpus+Taxon+Topo: `34.6%` Recall, `51.4%` F1 |
| **36-Claim External Public Advisories — Strictly Held-Out (`N=18`)** | **100.0% Precision [70.1–100] · 90.0% Recall [59.6–98.2] · 94.7% F1 · 0.0% FPR** | L1 Regex-Only: `20.0%` Recall, `28.6%` F1, **`25.0%` FPR** |
| **100K-GPU OC5 Bayesian Scenario & Paired-World MC (`N=2,000` worlds)** | **0.64% [0.5–0.8%] (`SL5`)** at `$11.20M/yr`, `4.1% GPU` (**Paired-World Median `117.2×`**, **5th–95th percentile `72×–202×`**) | Cyber-only SL3 baseline: `79.08% [78.3–79.9%] (SL1)`; Tornado ±50% max single-control swing `0.75 pp` |

---

## 2. Architectural & Scientific Breakthroughs Implemented (V11)

1. **Sentence-Level `Xenova/DeBERTa-v3-base-mnli-fever-anli` Wired Directly into Production (`src/llm/pipeline.ts`, `src/verifier/gates/localNli.ts`):**
   - Replaced small MNLI-only xsmall with FEVER/ANLI-trained **`Xenova/DeBERTa-v3-base-mnli-fever-anli` (`q8` ONNX)** evaluated over clean verbatim NVD/STIX sentences + structured factual CVSS/CPE sentences (zero editorialized titles), with passage-level entailment protection and sentence-level contradiction aggregation.
   - Wired directly into `runThreatIntelligencePipeline` (`src/llm/pipeline.ts`) so every live `/api/analyze` call executes full Hybrid Verification.
2. **Deterministic NVD 2.0 CVSS 3.1 Vector + Dynamic CPE Product Verification (`src/verifier/gates/cvssCpeCheck.ts`):**
   - Live-synced **16/16** NIST NVD 2.0 `cvssVector` strings and `nvdCpeProducts`, stripped editorialized hand-written titles and hardcoded fallback EPSS values in `aiDcCves.ts`.
   - Enforces deterministic `AV` (Local vs. Network vs. Physical), `PR` (Privileges Required), `C`/`I`/`A` impact exaggeration checks, and dynamic proper-noun/CPE product matching (catching `"Jenkins CVE-2024-27198"`, `"Redis CVE-2024-37032"`, `"NVIDIA Triton CVE-2024-0074"`, `"Ollama container escape"`, `"Zenbleed firmware rewrite"`) with zero hardcoded 15-product tables.
3. **Elimination of Blunt 35% Token Floor + Compositional Double/Incidental Negation Parity (`src/verifier/gates/g1Semantic.ts`):**
   - Removed the brittle 35% token-overlap cutoff so plain true ATT&CK claims (`"Adversary abuses valid accounts T1078 to log into the Slurm head node"`) verify cleanly.
   - Handles incidental prerequisite negations (*"doesn't need root privileges to escape"*) and even-parity double negations (*"It is not true that CVE-2024-0132 cannot enable container escape"*) while catching unseen epistemic/degree denials (*"disproven"*, *"myth"*, *"fictional"*, *"debunked"*, *"hardly permits"*, *"Zero H100 hosts"*).
4. **TRUE Paired-World Monte Carlo Sensitivity (`src/engine/pairedWorldUncertainty.ts`, `src/engine/sensitivity.ts`):**
   - Replaced deterministic mixed-world two-corner bounds with `N = 2,000` independent paired worlds using exact Shannon edge-factoring reachability (`median = 117.2×`, `5th–95th percentile = 72×–202×`).
5. **Production SRE Hygiene:** **88/88 tests pass**, `0` Biome warnings, `0` TypeScript errors, `0 : any`, `0 console.*`, `0` files `≥ 400` LOC in `src/`, hardened `Dockerfile`, and `0` spin metrics.

---

## 3. Reproducibility & Verification Commands

```bash
pnpm install --frozen-lockfile
pnpm run reproduce:paper
pnpm run build:paper-html
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```
