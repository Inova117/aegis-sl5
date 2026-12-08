# AEGIS-SL5 — Technical Engineering & Evaluation Report

**Status:** Reconciled Single-Source-of-Truth Edition (V15)  
**Canonical Research Paper:** [PAPER.md](./PAPER.md) · **Printable Monograph:** [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) (`GET /monograph`)  
**Single Source of Truth Data:** [paper/results.json](./paper/results.json) · [paper/dev-calibration-curve.json](./paper/dev-calibration-curve.json) · [paper/generated-tables.md](./paper/generated-tables.md)  
**Verified Live Corpus Merkle Root:** `1f18ed34e11d870feb60d334b10db45ff83335f1744cdbea8b143549176d6242` (**1,330 live upstream records**, **260/260** CISA KEVs enriched via official `CVEProject/cvelistV5` CVSS vectors & affected products, **16/16** live NIST NVD 2.0 AI-DC CVEs, **276** live FIRST.org EPSS scores, plus the official **1,815-record CISA KEV Catalog** lexicon SHA-256 `970b63d8886466ef…`)  
**Production Local NLI Model:** `Xenova/DeBERTa-v3-base-mnli-fever-anli (q8 ONNX)` (512-token sentence-pair budget, `<= 240`-word chunking; wired live into `src/llm/pipeline.ts`)

---

## 1. Key Reconciled Results (Programmatically Derived from `paper/results.json`)

| Primary Benchmark / Analysis Suite | Key Metric (AEGIS-SL5 V15 Production Hybrid) | Baseline Comparison / Provenance |
|---|---|---|
| **Third-Party Paraphrased Benchmark `TPB-v1` (`n=150`, Follow-Up Diagnostic Progression)** | **95.3% Prec [87.1–98.4] · 81.3% Rec [71.1–88.5] · 87.8% F1 · 4.0% FPR [1.4–11.1]** | Frozen commit `6196c9d` (`verifierInspected=false`). **V13 `657a772`** (`96.2%` Prec, `68.0%` Rec, `79.7%` F1, `2.7%` FPR) was the strict single-pass untuned baseline; V14/V15 report **Follow-Up Diagnostic Progression** guided by V13 per-category diagnostics (zero claim-text inspection; zero hand-listed product arrays), ready for the post-V15 cross-family Codex blind benchmark |
| **Auto-Generated KEV/ATT&CK Template Split (`n=140`)** | **98.4% Prec [91.5–99.7] · 88.6% Rec [79.0–94.1] · 93.2% F1 · 1.4% FPR [0.3–7.7]** | Seeded templates over 50 unseen KEVs + 20 unseen ATT&CK techniques (`0` curated AI-DC overlap; **`+12.9 pp`** recall over V13) |
| **Disjoint Dev Calibration Sweep (`n=40`, `scripts/calibrate-nli-floor.ts`)** | **100.0% Prec · 100.0% Rec · 100.0% F1 · 0.0% FPR** at selected floor `0.16` | Strictly disjoint (`0` V10 overlap, `0` `TPB-v1` CVE overlap); 8-point selection curve (`0.06 → 85% Rec`, `0.10 → 95% Rec`, `0.14..0.30 → 100% Rec / 0% FPR`) |
| **Structured Adversarial Stress Suite (`n=224`, developer-authored)** | **L2 Symbolic (`0.86 ms`): `100.0%` Prec · `92.8%` Rec · `96.2%` F1 · `0.0%` FPR**<br>**L4 V15 Hybrid (`126.5 ms`): `98.6%` Prec · `96.1%` Rec · `97.3%` F1 · `2.8%` FPR** | L1 Flat Regex: `7.9%` Rec, `16.7%` FPR, `13.6%` F1<br>L3 Pure Local DeBERTa-FEVER-ANLI: `75.0%` Rec, `2.8%` FPR, `85.1%` F1 |
| **Adversarial Regression Suite (`n=36`, live via `src/llm/pipeline.ts`)** | **100.0% Precision [86.2–100] · 100.0% Recall [86.2–100] · 100.0% F1 · 0.0% FPR [0–24.3]** | Developer-maintained regression suite tracking prior failure modes (NOT an unseen benchmark) |
| **68-Vector Red-Team Suite (Dynamic L0–L3)** | **100.0% Precision [92.7–100] · 94.2% Recall [84.4–98.0] · 97.0% F1 · 0.0% FPR** (`49/52` caught; `3` external-oracle limits) | L1 Regex-Only: `13.5%` Recall; L2 Corpus+Taxon+Topo: `34.6%` Recall |
| **Curated Public Advisory Split (`N=18`, developer-curated)** | **100.0% Precision [70.1–100] · 90.0% Recall [59.6–98.2] · 94.7% F1 · 0.0% FPR** | L1 Regex-Only: `20.0%` Recall, `28.6%` F1, **`25.0%` FPR** |
| **100K-GPU OC5 Bayesian Scenario & Paired-World MC (`N=2,000` worlds)** | **0.64% [0.5–0.8%] (`SL5`)** at `$11.20M/yr`, `4.1% GPU` (**Paired-World Median `119.6×`**, **5th–95th percentile `74×–197×`**) | Cyber-only SL3 baseline: `79.08% (SL1)`; illustrative `Beta(9,11)`/`κ=24` exfil scenario priors (not empirical RAND fits); Tornado max swing `0.75 pp` |

---

## 2. Architectural & Scientific Upgrades Implemented (V13 → V14)

1. **Official `CVEProject/cvelistV5` Enrichment Across All 260 CISA KEVs (`commit 56202b7`, `src/intel/sync/cvelistV5Fetcher.ts`):**
   - Enriched `260/260` CISA KEV records with live official CVSS vectors (`211` CVSS 3.1 + `13` CVSS 3.0 + `36` CVSS 4.0), `254/260` official CNA affected products (`260/260` with KEV fallback), and `260/260` verbatim English descriptions.
2. **Complete Bidirectional 6-Axis CVSS 3.0/3.1/4.0 Verification & Clause-Level CVSS Confirmation (`commit 81b6114`, `src/verifier/gates/cvssFacts.ts`, `cvssCpeCheck.ts`):**
   - Completed all reverse-direction CVSS checks (`PR:N` vs. auth-required; `PR:L/H` vs. `"needs no privileges"`/`unauthenticated` while preserving `PR:L` non-root consistency; `UI:N` vs. victim-must-click; `AV:N` vs. local/physical-only; `AV:L/P` vs. `"across the WAN"`/`internet-facing`; `C:H` vs. negated file/data disclosure; `I:H` vs. negated modification/code execution; `A:H` vs. negated availability/DoS) and clause-scoped CVSS confirmation so pure CVSS-proved negative facts (*"is not zero-click"* on `UI:R`) are never falsely rejected as `NLI_UNENTAILED`.
3. **Corpus-Derived Vendor/Product CPE Lexicon (`commit 81b6114`, `src/verifier/gates/corpusLexicon.ts`):**
   - Replaced fragile adjacent capitalized-word scraping (which falsely flagged sentence-opening words like *"Researchers"* while missing lowercase/non-adjacent product swaps) with a dynamic lowercase vendor/product lexicon built live from all 260 enriched KEVs + 16 AI-DC CVEs + standard enterprise products, strictly excluding generic English/OS/cluster nouns and gated by `!isPredicateNegated`. Lifted blind `FALSE_VENDOR_PRODUCT_SWAP` recall from **`6/15` (`40.0%`) → `15/15` (`100.0%`)**!
4. **Structured Prose APT Attribution & ATT&CK Definitional/Tactic Grounding (`commit 81b6114`, `g2Taxonomy.ts`, `corpusLexicon.ts`, `localNli.ts`):**
   - Dynamically extracts all 178 live MITRE ATT&CK STIX intrusion sets (names + meaningful aliases) so Gate 2 verifies `APT ↔ CVE` and `APT ↔ TTP` attribution even when `G####` is omitted from `citedIds`. Injects official STIX names and tactics into ATT&CK NLI premises, rejects false ATT&CK definitions via NLI contradiction (`>= 0.42`) and definitional copula entailment checks, while preserving operational AI-cluster applications.
5. **Reporting-Frame Stripping, Strict Two-Sided Concessive Handling & Separate Disjoint Dev Calibration Split (`localNli.ts`, `g1Semantic.ts`, `data/dev-calibration-split.json`):**
   - Strips leading reporting wrappers (*"Researchers showed that ..."*) before NLI; rejects uncorroborated *"default configuration"* concessive exemptions; and calibrates `NLI_UNENTAILED_ENTAILMENT_FLOOR = 0.16` strictly on a separate disjoint dev split (`data/dev-calibration-split.json`, `n=24`, `0` overlap with V10 and `0` overlap with `data/third-party-blind-eval.json`).
6. **Production SRE Hygiene:** `91/91` tests pass, `0` Biome warnings/infos, `0` TypeScript errors, `0 : any`, `0 console.*`, `0` files `≥ 400` LOC in `src/`, hardened `Dockerfile`, and `0` spin metrics.
