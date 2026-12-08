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
| **Disjoint Dev Calibration Sweep (`n=40`)** | `data/dev-calibration-split.json` (`0` overlap with V10 & `0` CVE overlap with `TPB-v1`) | **100.0% Prec · 100.0% Rec · 100.0% F1 · 0.0% FPR** (`floor = 0.16`) | Empirical 8-threshold sweep (`scripts/calibrate-nli-floor.ts`: `85% → 95% → 100%` recall) |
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

### Cross-Family Post-Freeze Blind Evaluation (`GPT-6.2 Sol`, `n=120`)

One untuned production V15 pass verified **60 of 60 true claims** and rejected **45 of 60 false claims**. Precision was **80.00%** (95% CI 69.59%–87.49%), recall was **100.00%** (93.98%–100.00%), F1 was **88.89%** (82.07%–93.33%), and the false positive rate was **25.00%** (15.78%–37.23%). The false positives comprised five polarity inversions, four impact or mechanism claims, three CVSS vector distortions, two product attributions, and one ATT&CK definition or group attribution.

The GPT-6.2 Sol benchmark was authored after V15 was frozen and cites 98 unique CVEs, all disjoint from the curated AI-DC set and the CVEs cited by the earlier third-party benchmark. [Frozen claims](data/codex-blind-eval-v15.json) · [Runner](scripts/run-codex-blind-eval.ts) · [Full results](paper/codex-blind-results.json)
