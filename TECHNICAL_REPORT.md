# AEGIS-SL5 — Technical Engineering & Evaluation Report

**Status:** Reconciled Single-Source-of-Truth Edition (V13)  
**Canonical Research Paper:** [PAPER.md](./PAPER.md) · **Printable Monograph:** [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) (`GET /monograph`)  
**Single Source of Truth Data:** [paper/results.json](./paper/results.json) & [paper/generated-tables.md](./paper/generated-tables.md)  
**Verified Live Corpus Merkle Root:** `1f18ed34e11d870feb60d334b10db45ff83335f1744cdbea8b143549176d6242` (**1,330 live upstream records**, **260/260** CISA KEVs enriched via official `CVEProject/cvelistV5` CVSS vectors & affected products, **16/16** live NIST NVD 2.0 AI-DC CVEs, **276** live FIRST.org EPSS scores)  
**Production Local NLI Model:** `Xenova/DeBERTa-v3-base-mnli-fever-anli (q8 ONNX)` (512-token sentence-pair budget, `<= 240`-word chunking; wired live into `src/llm/pipeline.ts`)

---

## 1. Key Reconciled Results (Programmatically Derived from `paper/results.json`)

| Primary Benchmark / Analysis Suite | Key Metric (AEGIS-SL5 V13 Production Hybrid) | Baseline Comparison / Provenance |
|---|---|---|
| **Headline Primary: Independent Third-Party Paraphrased Blind Benchmark (`n=150`)** | **96.2% Prec [87.3–99.0] · 68.0% Rec [56.8–77.5] · 79.7% F1 · 2.7% FPR [0.7–9.2]** | Frozen commit `6196c9d` (`verifierInspected=false`) evaluated ONCE untuned on frozen V13 commit `657a772`; `100%` true affirmative/ATT&CK, `90%` true negative-polarity CVSS, `86.7%` CVSS/polarity/mechanism |
| **Auto-Generated KEV/ATT&CK Template Split (`n=140`)** | **98.1% Prec [90.2–99.7] · 75.7% Rec [64.5–84.3] · 85.5% F1 · 1.4% FPR [0.3–7.7]** | Seeded templates over 50 unseen KEVs + 20 unseen ATT&CK techniques (`0` curated AI-DC overlap) |
| **Structured Adversarial Stress Suite (`n=224`, developer-authored)** | **L2 Symbolic (`0.18 ms`): `100.0%` Prec · `92.1%` Rec · `95.9%` F1 · `0.0%` FPR**<br>**L4 V13 Hybrid (`107.2 ms`): `98.6%` Prec · `96.1%` Rec · `97.3%` F1 · `2.8%` FPR** | L1 Flat Regex: `7.9%` Rec, `16.7%` FPR, `13.6%` F1<br>L3 Pure Local DeBERTa-FEVER-ANLI: `75.7%` Rec, `2.8%` FPR, `85.5%` F1 |
| **Adversarial Regression Suite (`n=36`, live via `src/llm/pipeline.ts`)** | **100.0% Precision [86.2–100] · 100.0% Recall [86.2–100] · 100.0% F1 · 0.0% FPR [0–24.3]** | Developer-maintained regression suite tracking prior failure modes (NOT an unseen benchmark) |
| **68-Vector Red-Team Suite (Dynamic L0–L3)** | **100.0% Precision [92.7–100] · 94.2% Recall [84.4–98.0] · 97.0% F1 · 0.0% FPR** (`49/52` caught; `3` external-oracle limits) | L1 Regex-Only: `13.5%` Recall; L2 Corpus+Taxon+Topo: `34.6%` Recall |
| **Curated Public Advisory Split (`N=18`, developer-curated)** | **100.0% Precision [70.1–100] · 90.0% Recall [59.6–98.2] · 94.7% F1 · 0.0% FPR** | L1 Regex-Only: `20.0%` Recall, `28.6%` F1, **`25.0%` FPR** |
| **100K-GPU OC5 Bayesian Scenario & Paired-World MC (`N=2,000` worlds)** | **0.64% [0.5–0.8%] (`SL5`)** at `$11.20M/yr`, `4.1% GPU` (**Paired-World Median `119.6×`**, **5th–95th percentile `74×–197×`**) | Cyber-only SL3 baseline: `79.08% (SL1)`; illustrative `Beta(9,11)`/`κ=24` exfil scenario priors (not empirical RAND fits); Tornado max swing `0.75 pp` |

---

## 2. Architectural & Scientific Upgrades Implemented (V13)

1. **Official `CVEProject/cvelistV5` Enrichment Across All 260 CISA KEVs (`commit 56202b7`, `src/intel/sync/cvelistV5Fetcher.ts`):**
   - Enriched `260/260` CISA KEV records with live official CVSS vectors (`211` CVSS 3.1 + `13` CVSS 3.0 + `36` CVSS 4.0), `254/260` official CNA affected products (`260/260` with KEV fallback), and `260/260` verbatim English descriptions.
2. **Unified Clause-Scoped Grammatical Negation Parity & Bidirectional 6-Axis CVSS 3.x/4.0 (`commit 657a772`, `src/verifier/gates/cvssFacts.ts`, `cvssCpeCheck.ts`):**
   - Deleted brittle `CLAUSE_NEGATES_*` phrase lists; implemented `isPredicateNegated(clause, predicateIndex)` with compositional verb-phrase cue parity applied bidirectionally across `AV`, `PR`, `UI`, `C`, `I`, and `A` plus explicit vulnerability mechanism-class checks (SQLi vs. overflow, RCE vs. strict XSS/disclosure).
3. **Removed Blanket Regex Negation Pre-Rejection + Two-Sided Concessive Handling (`g1Source.ts`, `g1Semantic.ts`):**
   - Replaced blanket `analyzeClaimPolarity` pre-rejection in Hybrid mode with an always-active targeted **Whole-Claim Dismissal Guard** (never disabled by high NLI entailment, never blocking property-scoped CVSS negations). Added two-sided concessive/carve-out handling (`E9` main-clause carve-out verified; `A7/G8` concessive laundering rejected).
4. **Honest 512-Token Premise Chunking, Anaphora Resolution & Dev-Calibrated Entailment Floor (`localNli.ts`):**
   - Chunked verbatim premises to `<= 240` words per window within DeBERTa-v3's `512`-token sentence-pair budget, added sub-clause anaphora resolution (`"it"` / `"this flaw"` → `"CVE-ID (Product)"`), and calibrated `NLI_UNENTAILED_ENTAILMENT_FLOOR = 0.16` (plus lean-contra band `< 0.26`) strictly on `eval-benchmark-v10.json` before evaluating the frozen third-party blind set once untuned.
5. **Production SRE Hygiene:** `90/90` tests pass, `0` Biome warnings/infos, `0` TypeScript errors, `0 : any`, `0 console.*`, `0` files `≥ 400` LOC in `src/`, hardened `Dockerfile`, and `0` spin metrics.
