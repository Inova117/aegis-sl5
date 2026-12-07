# AEGIS-SL5 — Technical Engineering & Evaluation Report

**Status:** Reconciled Single-Source-of-Truth Edition (V12)  
**Canonical Research Paper:** [PAPER.md](./PAPER.md) · **Printable Monograph:** [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) (`GET /monograph`)  
**Single Source of Truth Data:** [paper/results.json](./paper/results.json) & [paper/generated-tables.md](./paper/generated-tables.md)  
**Verified Live Corpus Merkle Root:** `8fbf167440caca4d0c97d795b45212cfb0ffc8cb08fc1f827376622c4a202504` (**1,330 live upstream records**, **16/16 live NIST NVD 2.0 + CVSS 3.1 vectors**, **276 live FIRST.org EPSS**, synced `2026-12-07T21:25:02.867Z`)  
**Production Local NLI Model:** `Xenova/DeBERTa-v3-base-mnli-fever-anli (q8 ONNX)` (wired live into `src/llm/pipeline.ts`)

---

## 1. Key Reconciled Results (Programmatically Derived from `paper/results.json`)

Every number below matches `paper/results.json`, `PAPER.md`, `README.md`, `JUDGE_DEMO_SCRIPT.md`, `submission/APART_RESEARCH_SUBMISSION.md`, and the live UI (`N=10,000, seed=20261205`) with zero circular metrics, zero hardcoded baselines, and zero spin metrics. *(The 24-scenario internal structural sanity check is demoted to Appendix B of [PAPER.md](./PAPER.md).)*

| Primary Benchmark / Analysis Suite | Key Metric (AEGIS-SL5 V12 Production Hybrid) | Baseline Comparison / Provenance |
|---|---|---|
| **Headline: Blind Auto-Generated Unseen KEV & ATT&CK (`n=140`, 0 overlap, untuned)** | **100.0% Prec [93.4–100] · 77.1% Rec [66.0–85.4] · 87.1% F1 · 0.0% FPR [0–5.2]** | 50 strictly unseen CISA KEVs + 20 unseen ATT&CK techniques (`seed=20261207`); `70/70` true accepted; un-enriched KEV misses quantify NVD CVSS/CPE lift |
| **Structured Adversarial Stress Suite (`n=224`, developer-authored)** | **L2 Symbolic + CVSS/CPE (`0.16 ms`): `100.0%` Prec · `94.1%` Rec · `96.9%` F1 · `0.0%` FPR**<br>**L4 Production Hybrid (`111.3 ms`): `100.0%` Prec · `99.3%` Rec · `99.7%` F1 · `0.0%` FPR** | L1 Flat Regex: `7.9%` Rec, `16.7%` FPR, `13.6%` F1<br>L3 Pure Local DeBERTa-FEVER-ANLI: `76.3%` Rec, `0.0%` FPR, `86.6%` F1 |
| **Adversarial Regression Suite (`n=36`, live via `src/llm/pipeline.ts`)** | **100.0% Precision [85.7–100] · 95.8% Recall [79.8–99.3] · 97.9% F1 · 0.0% FPR [0–24.3]** | Developer-maintained regression suite tracking previously discovered failure modes (NOT an unseen benchmark) |
| **68-Vector Red-Team Suite (Dynamic L0–L3)** | **100.0% Precision [92.7–100] · 94.2% Recall [84.4–98.0] · 97.0% F1 · 0.0% FPR** (`49/52` caught; `3` external-oracle limits = `5.8%` evasion) | L1 Regex-Only: `13.5%` Recall, `23.7%` F1; L2 Corpus+Taxon+Topo: `34.6%` Recall, `51.4%` F1 |
| **Curated Public Advisory Split (`N=18`, developer-curated)** | **100.0% Precision [70.1–100] · 90.0% Recall [59.6–98.2] · 94.7% F1 · 0.0% FPR** | L1 Regex-Only: `20.0%` Recall, `28.6%` F1, **`25.0%` FPR** |
| **100K-GPU OC5 Bayesian Scenario & Paired-World Beta MC (`N=2,000` worlds)** | **0.64% [0.5–0.8%] (`SL5`)** at `$11.20M/yr`, `4.1% GPU` (**Paired-World Median `119.6×`**, **5th–95th percentile `74×–197×`**) | Cyber-only SL3 baseline: `79.08% [78.3–79.9%] (SL1)`; stochastic Beta exfil sampling; Tornado ±50% max swing `0.75 pp` |

---

## 2. Architectural & Scientific Breakthroughs Implemented (V12)

1. **Fail-Closed Sub-Clause NLI + Exact CVSS 3.1 Spec Premises (`src/verifier/gates/cvssFacts.ts`, `src/verifier/gates/localNli.ts`, `src/verifier/gates/g1Source.ts`):**
   - Decomposes multi-clause claims along `;`, `but`, `however`, `though`, `although`, `whereas`, `while`, `except (that|when|where)` and binds each clause strictly to its own CVE(s)/technique(s)—defeating Multi-CVE laundering and concessive laundering (*"...except that it never reaches the host filesystem"*).
   - Removes 1,400-char premise truncation, emits exact strictly factual CVSS 3.1 spec sentences (`AV`, `PR`, `UI`, `C`, `I`, `A`, CPE product) + official STIX technique headers, and fails closed on **both** `NLI_CONTRADICTION` and unentailed CVE claims (`NLI_UNENTAILED`).
   - Preserves ALL true negative-polarity SL5 CVSS facts (`Zenbleed AV:L`, `CVE-2024-1086 AV:L`, `CVE-2024-0132 CDI`, `CVE-2024-0074 C:N`, `CVE-2024-47575 PR:N`) via CVSS-corroborated polarity stripping + NLI entailment, while catching matrix-negation frames (*"Claims that X are unfounded"*, *"Architectural isolation rules out X"*) where DeBERTa-v3 exhibits negation blindness.
2. **All-6-Dimension Per-Clause CVSS 3.1 & Dynamic Appositive/Participial/Lowercase CPE Verification (`src/verifier/gates/cvssCpeCheck.ts`):**
   - Enforces `AV`, `PR`, `UI`, `C`, `I`, and `A` per bound clause (never suppressed by co-cited CVEs unless explicitly chained).
   - Catches pre-CVE, appositive (*"`CVE-2024-27198`, a flaw in Atlassian Bamboo"*), participial (*"`CVE-2024-3400` affecting Cisco ASA"*), and lowercase (*"the gitea `CVE-2024-27198`"*) product mismatches dynamically against live NVD CPEs without falsely flagging deployment-target prepositions (*"on NVIDIA H100 Slurm nodes"*).
3. **Paired-World Beta Exfiltration Sampling (`src/engine/pairedWorldUncertainty.ts`):**
   - Replaces constant exfiltration pass probabilities with seeded Marsaglia-Tsang Gamma/Beta sampling (`Beta(9, 11)` shared efficacy + `Beta(24μ, 24(1-μ))` channel pass draws) inside every one of the `N = 2,000` paired worlds (`median = 119.6×`, `p5–p95 = 74×–197×`).
4. **Genuinely Independent Blind Auto-Generated Evaluation (`data/blind-nvd-stix-eval.json`, `src/benchmark/blindEval.ts`, `GET /api/benchmark/blind`):**
   - Programmatically samples 50 unseen CISA KEVs and 20 unseen MITRE ATT&CK techniques (`n=140`, `seed=20261207`, `0` overlap with all 16 curated AI-DC CVEs and all developer benchmarks) and evaluates the production verifier unmodified and untuned (`100.0%` Precision, `77.1%` Recall, `87.1%` F1, `0.0%` FPR).
5. **100% Evaluation Honesty & SRE Hygiene:**
   - Renamed the 36-probe suite to **Adversarial Regression Suite**, removed `"Strictly Held-Out"` from developer-curated splits, and verified `0` Biome warnings, `0` TypeScript errors, `0 : any`, `0 console.*`, `0` files `≥ 400` LOC in `src/`, hardened `Dockerfile`, and `0` spin metrics.

---

## 3. Reproducibility & Verification Commands

```bash
pnpm install --frozen-lockfile
pnpm run reproduce:paper
pnpm run build:paper-html
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```
