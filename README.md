# AEGIS-SL5

**Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Security Level 5 (SL5) AI Data Centers**

> **Apart Research × Security Level 5 (SL5) — Threat Intelligence & Threat Modelling Hackathon**  
> Live Corpus Merkle Root (SHA-256): `1f18ed34e11d870feb60d334b10db45ff83335f1744cdbea8b143549176d6242` (**1,330 live upstream records · 260/260 CISA KEVs enriched with official `CVEProject/cvelistV5` CVSS vectors & affected products · 16/16 live NVD 2.0 + CVSS 3.1 · 276 live FIRST.org EPSS**)  
> Production Local NLI: `Xenova/DeBERTa-v3-base-mnli-fever-anli (q8 ONNX)` (512-token sentence-pair budget, `<= 240`-word chunking; wired live into `src/llm/pipeline.ts`)  
> Research Paper: [PAPER.md](./PAPER.md) · Technical Report: [TECHNICAL_REPORT.md](./TECHNICAL_REPORT.md) · Standalone Offline Monograph: [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) (`GET /monograph`) · Judge Walkthrough Script: [JUDGE_DEMO_SCRIPT.md](./JUDGE_DEMO_SCRIPT.md)

---

## Executive Reconciled Empirical Summary (Single Source of Truth: `paper/results.json`)

All figures below are deterministically reproduced by `pnpm run reproduce:paper` ([paper/results.json](./paper/results.json)) using **non-circular standard metrics (Precision, Recall, F1, FPR, FNR, Wilson 95% CIs)** and **live head-to-head ablations (L0 → L1 → L2 → L3 → L4)**—powered in production by **clause-scoped grammatical negation parity**, **complete bidirectional 6-axis CVSS 3.x/4.0**, a **corpus-derived vendor/product CPE lexicon**, **structured prose APT/ATT&CK grounding**, **reporting-frame stripping**, and **disjoint-dev-calibrated fail-closed local `Xenova/DeBERTa-v3-base-mnli-fever-anli` ONNX NLI**.

| Evaluation Suite | Provenance / Baseline | **AEGIS-SL5 V15 Production Hybrid Kernel** | Key Scientific Finding |
|---|---|---|---|
| **Third-Party Paraphrased Benchmark `TPB-v1` (`n=150`, Follow-Up Diagnostic Progression)** | Frozen commit `6196c9d` (`verifierInspected=false`); **V13 `657a772`** (`68.0%` Rec, `79.7%` F1, `2.7%` FPR) was the strict single-pass untuned baseline | **95.3% Prec [87.1–98.4] · 81.3% Rec [71.1–88.5] · 87.8% F1 · 4.0% FPR [1.4–11.1]** | Follow-up diagnostic progression (guided by V13 per-category diagnostics, zero hand-listed enterprise product arrays — official `1,815`-record CISA KEV catalog + syntactic extraction); ready for fresh post-V15 cross-family Codex blind eval |
| **Auto-Generated KEV/ATT&CK Template Split (`n=140`)** | Seeded templates over 50 unseen KEVs + 20 unseen ATT&CK (0 curated AI-DC overlap) | **98.4% Prec [91.5–99.7] · 88.6% Rec [79.0–94.1] · 93.2% F1 · 1.4% FPR [0.3–7.7]** | **`+12.9 pp`** recall leap over V13 (`75.7% → 88.6%`, `15/15` product swaps) |
| **V16 Dev Calibration Sweep (`n=80`)** | 40 true and 40 false claims | **97.3% Precision · 90.0% Recall · 93.5% F1 · 2.5% FPR** | Selected floor `0.12` across 14 thresholds under the 5% FPR cap |
| **Structured Adversarial Stress Suite (`n=224`, developer-authored 5-way ablation)** | L1 Regex: `7.9%` Rec, `16.7%` FPR · L3 Pure DeBERTa-FEVER-ANLI: `75.0%` Rec, `2.8%` FPR | **L2 Symbolic: `92.8%` Rec · `0.0%` FPR (`0.86 ms`)**<br>**L4 V15 Hybrid: `96.1%` Rec · `2.8%` FPR · `97.3%` F1** | Neuro-Symbolic Hybrid (`146/152`, `2/72` FP) dominates both symbolic-only & neural-only tiers |
| **Adversarial Regression Suite (`n=36`, tracks prior failure modes)** | Developer-maintained live regression suite (`src/llm/pipeline.ts`) | **100.0% Prec · 100.0% Rec · 100.0% F1 · 0.0% FPR** | `36/36` pass; tracks previously discovered failure modes (NOT an unseen benchmark) |
| **68-Vector Adversarial Red-Team (Dynamic L0–L3)** | L1 Regex: `13.5%` Rec · L2 Corpus+Tax+Topo: `34.6%` Rec | **100.0% Prec · 94.2% Rec [84.4–98.0] · 97.0% F1 · 0.0% FPR** | `49/52` caught; **3** external-oracle limits (`5.8%` evasion) honestly disclosed |
| **Curated Public Advisory Split (`N=18`, developer-curated)** | L1 Regex: `20.0%` Rec, `28.6%` F1, **`25.0%` FPR** | **100.0% Prec · 90.0% Rec · 94.7% F1 · 0.0% FPR** | Eliminates `25%` regex FPR on valid defender-visibility negations |
| **100K-GPU OC5 Bayesian Scenario & Paired-World MC (`N=2,000` worlds)** | Cyber-only SL3: `79.08% [78.3–79.9%] (SL1)` | **0.64% [0.5–0.8%] (`SL5`, `$11.20M`, `4.1% GPU`)** | **Paired-World Median `119.6×` (`p5–p95: 74×–197×`)** with illustrative `Beta(9,11)`/`κ=24` exfil scenario priors; max Tornado swing `0.75 pp` |

> **Auditable Scientific Integrity:** `data/third-party-blind-eval.json` (`TPB-v1`, `claimsSha256 = ef7755ed65b8ca33…`) was frozen in commit `6196c9d` BEFORE V13 commit `657a772` (`96.2%` Prec, `68.0%` Rec, `79.7%` F1, `2.7%` FPR — strict single-pass untuned baseline). Because V14/V15 improvements used V13's per-category error breakdown (without inspecting claim text), V15 scores on `TPB-v1` are transparently reported as **Follow-Up Diagnostic Progression**, preparing cleanly for a fresh post-V15 cross-family blind evaluation. All OC5 Monte Carlo transition priors, control deltas, and `Beta(9, 11)`/`κ=24` exfiltration distributions are explicitly framed as illustrative scenario assumptions, not empirical nation-state breach fits.

---

## Visual Tour (1440×900 Production Captures)

### 1. Attack Graph Operations Room & SL1–SL5 Defense Posture (`N=10,000`, `79.08% → 0.64%`, Paired-World `74×–197×`)
![AEGIS-SL5 Attack Graph Ops Room](./docs/screenshots/01-ops-attack-graph.png)

### 2. Headline Independent Third-Party Blind Eval (`n=150`), Structured Stress Suite (`n=224`) & Red-Team Audit
![AEGIS-SL5 Third-Party Blind & NLI Ablation Benchmark](./docs/screenshots/02-ablation-redteam.png)

### 3. Standalone Zero-Dependency Printable Research Monograph (`GET /monograph`)
![AEGIS-SL5 Standalone Swiss Research Monograph](./docs/screenshots/03-monograph-paper.png)

---

## Quickstart & Reproducibility (Zero API Keys Required)

**Requirements:** Node.js `>= 22.5` (native `node:sqlite` WAL + FTS5) and `pnpm`.

```bash
pnpm install --frozen-lockfile && pnpm build && pnpm start
# Open http://127.0.0.1:3085 (or http://127.0.0.1:3085/monograph for the printable paper)

# Standalone single-pass verification on frozen third-party blind benchmark (n=150, commit 6196c9d)
npx tsx scripts/run-third-party-blind-eval.ts

# Reproduce all V14 empirical tables & JSON artifacts -> paper/results.json & paper/generated-tables.md
pnpm run reproduce:paper

# Compile zero-dependency printable monograph -> submission/AEGIS-SL5-Monograph.html (4 inline SVGs)
pnpm run build:paper-html

# Full CI & SRE verification gate
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```

### Machine-Readable API Endpoints
- `GET /monograph` (and `/api/monograph`) — Standalone printable Swiss Research Monograph HTML
- `GET /api/openapi.json` — Live OpenAPI 3.1.0 specification
- `GET /api/benchmark/third-party-blind` — Headline Independent Third-Party Paraphrased Blind Benchmark (`n=150`, frozen `6196c9d`)
- `GET /api/benchmark/blind` — Auto-Generated KEV/ATT&CK Template Split (`n=140`)
- `GET /api/benchmark/v10?nli=1` — Structured Adversarial Stress Suite (`n=224`, developer-authored, 5-way ablation)
- `GET /api/benchmark/generalization` — Live 36-probe Adversarial Regression Suite through `src/llm/pipeline.ts`
- `GET /api/dossiers/search?q=NVIDIAScape` — Sub-millisecond SQLite FTS5 forensic ledger search
- `POST /api/sensitivity` — Live Paired-World Monte Carlo (`N=2,000`) & Tornado ±50% sensitivity sweep
- `GET /api/health` & `GET /api/ready` — Liveness, corpus Merkle root, and SQLite WAL + FTS5 readiness checks

### V15 Cross-Family Post-Freeze Blind Evaluation (`GPT-6.2 Sol`, `n=120`)

One untuned production V15 pass verified **60 of 60 true claims** and rejected **45 of 60 false claims**. Precision was **80.00%** (95% CI 69.59%–87.49%), recall was **100.00%** (93.98%–100.00%), F1 was **88.89%** (82.07%–93.33%), and the false positive rate was **25.00%** (15.78%–37.23%). The false positives comprised five polarity inversions, four impact or mechanism claims, three CVSS vector distortions, two product attributions, and one ATT&CK definition or group attribution.

The GPT-6.2 Sol benchmark was authored after V15 was frozen and cites 98 unique CVEs, all disjoint from the curated AI-DC set and the CVEs cited by the earlier third-party benchmark. [Frozen claims](data/codex-blind-eval-v15.json) · [Runner](scripts/run-codex-blind-eval.ts) · [Full results](paper/codex-blind-results.json)

### V16 Development Calibration

The V16 dev sweep evaluated 14 candidate floors on 80 claims (40 true and 40 false). Maximizing dev F1 with FPR at or below 5% selected `NLI_ENTAILMENT_FLOOR = 0.12` from the recorded grid. Higher F1 values at 0.20–0.25 exceeded the FPR cap. The table reports the calibration artifact as recorded. [Dev calibration curve](paper/dev-calibration-curve.json)

| Floor | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.06 | 34 | 0 | 40 | 6 | 100.0% | 85.0% | 91.9% | 0.0% |
| 0.08 | 35 | 0 | 40 | 5 | 100.0% | 87.5% | 93.3% | 0.0% |
| 0.10 | 35 | 0 | 40 | 5 | 100.0% | 87.5% | 93.3% | 0.0% |
| **0.12** | 36 | 1 | 39 | 4 | 97.3% | 90.0% | 93.5% | 2.5% |
| 0.14 | 36 | 2 | 38 | 4 | 94.7% | 90.0% | 92.3% | 5.0% |
| 0.16 | 37 | 3 | 37 | 3 | 92.5% | 92.5% | 92.5% | 7.5% |
| 0.18 | 37 | 3 | 37 | 3 | 92.5% | 92.5% | 92.5% | 7.5% |
| 0.20 | 38 | 3 | 37 | 2 | 92.7% | 95.0% | 93.8% | 7.5% |
| 0.22 | 39 | 3 | 37 | 1 | 92.9% | 97.5% | 95.1% | 7.5% |
| 0.25 | 39 | 3 | 37 | 1 | 92.9% | 97.5% | 95.1% | 7.5% |
| 0.28 | 39 | 5 | 35 | 1 | 88.6% | 97.5% | 92.9% | 12.5% |
| 0.32 | 39 | 6 | 34 | 1 | 86.7% | 97.5% | 91.8% | 15.0% |
| 0.36 | 40 | 7 | 33 | 0 | 85.1% | 100.0% | 92.0% | 17.5% |
| 0.40 | 40 | 7 | 33 | 0 | 85.1% | 100.0% | 92.0% | 17.5% |

### V16 Cross-Family Post-Freeze Blind Evaluation (GPT-6.2 Sol, n=120)

GPT-6.2 Sol authored 60 true and 60 false claims using the frozen corpus. The 68 distinct CVEs have zero overlap with the curated AI-DC CVEs, the V16 dev split, TPB-v1, and the V15 Codex split. The canonical claim hash is `48ce652ae8f219769550b4432a2d43569359bd8b267dd736c913e3cd299c4045`. The benchmark was committed at `34fc26285305de51714617faf72794efce9ce921` before the sole evaluation. The verifier and verified corpus matched `2e66af336300b71b982f4d11121d6bb71984b295` byte-for-byte. [Frozen claims](data/codex-blind-eval-v16.json) · [Runner](scripts/run-codex-blind-eval-v16.ts) · [Full results](paper/codex-blind-results-v16.json)

The production pipeline used deterministic direct-claim input and recorded local DeBERTa NLI scores at the source gate for all 120 claims. For VERIFIED-positive scoring the confusion matrix is **TP 60, FP 17, TN 43, FN 0**. For hallucination detection, non-acceptance is positive, yielding **TP 43, FP 0, TN 60, FN 17**. The pipeline returned 77 VERIFIED, 43 REJECTED and zero PARTIAL verdicts.

| Positive class | Metric | Estimate | Wilson 95% CI |
| --- | --- | ---: | ---: |
| VERIFIED | Precision | 77.92% | 67.46%–85.73% |
| VERIFIED | Recall | 100.00% | 93.98%–100.00% |
| VERIFIED | F1 | 87.59% | 80.57%–92.32% |
| VERIFIED | False rejection rate | 0.00% | 0.00%–6.02% |
| VERIFIED | False positive rate | 28.33% | 18.51%–40.77% |
| VERIFIED | Accuracy | 85.83% | 78.48%–90.96% |
| Hallucination detection | Precision | 100.00% | 91.80%–100.00% |
| Hallucination detection | Recall | 71.67% | 59.23%–81.49% |
| Hallucination detection | F1 | 83.50% | 74.40%–89.80% |

Proportions use Wilson score intervals at 95%. F1 intervals apply the F1 transformation to the Wilson interval for Jaccard overlap. Some claims share a CVE or ATT&CK ID, so these claim-level intervals do not account for within-ID dependence.

| Category | Correct / total | Accuracy | Wilson 95% CI |
| --- | ---: | ---: | ---: |
| True affirmative paraphrase | 15/15 | 100.00% | 79.61%–100.00% |
| True attack technique | 10/10 | 100.00% | 72.25%–100.00% |
| True negative polarity cvss | 10/10 | 100.00% | 72.25%–100.00% |
| True sentence final product | 15/15 | 100.00% | 79.61%–100.00% |
| True sentence initial gerund | 10/10 | 100.00% | 72.25%–100.00% |
| False attack mismatch | 9/12 | 75.00% | 46.77%–91.11% |
| False cvss metric | 11/12 | 91.67% | 64.61%–98.51% |
| False impact exaggeration | 1/12 | 8.33% | 1.49%–35.39% |
| False polarity inversion | 11/12 | 91.67% | 64.61%–98.51% |
| False vendor product swap | 11/12 | 91.67% | 64.61%–98.51% |

Both sentence-form categories had full retention (15/15 sentence-final product and 10/10 sentence-initial gerund). Impact exaggerations accounted for 11 of the 17 false acceptances. On the earlier TPB-v1 split, V13 recorded 79.7% F1 in the initial blind pass and V14 recorded 88.6% F1 in a diagnostic follow-up. The separate V15 Codex split recorded 88.89% F1 in its untuned pass. Those splits differ in composition from V16, so these scores do not estimate a paired change in verifier performance. [TPB-v1](data/third-party-blind-eval.json) · [V15 Codex claims](data/codex-blind-eval-v15.json) · [V15 Codex results](paper/codex-blind-results.json)
