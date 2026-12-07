# Apart Research × Security Level 5 (SL5) — Official Submission Dossier

## Project Title
**AEGIS-SL5: Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Frontier AI Data Centers**

## One-Line Summary
An open-source, receipt-backed threat intelligence and SL5 scenario-modeling platform whose production pipeline (`src/llm/pipeline.ts`) audits every atomic claim via a **Neuro-Symbolic 6-Gate Verification Kernel (Per-Clause All-6-Dimension NVD CVSS 3.1 & Dynamic CPE + CVSS-Corroborated Compositional Polarity + Fail-Closed Local ONNX `Xenova/DeBERTa-v3-base-mnli-fever-anli`, G1–G6)** anchored in **1,330 live SHA-256 Merkle-sealed MITRE/CISA/NVD/FIRST.org EPSS records**, with transactional SQLite WAL + FTS5 human sign-off and `N=2,000` Paired-World Beta Monte Carlo sensitivity.

---

## Why This Matters for Apart Research & SL5

1. **Verifiability Over Vibes ("Human analysts can reliably check and trust"):** Every atomic claim carries verbatim upstream MITRE/CISA/NVD descriptions, live CVSS 3.1 vectors & CPEs, live FIRST.org EPSS probabilities, official URLs, G1–G6 gate traces, canonical SHA-256 Merkle leaf receipts, and a cryptographically chained SQLite WAL + FTS5 human sign-off ledger (`BEGIN IMMEDIATE` transactions, `schema_migrations`, live FTS5 search at `GET /api/dossiers/search`). Any 1-byte tamper is pinpointed offline via `pnpm verify:receipt`.
2. **100% Live Authoritative Corpus (Zero Editorialized Titles, Zero Hand-Written CVE Summaries or Hardcoded EPSS):** Synced live on `2026-12-07T21:25:02.867Z` (`pnpm sync:intel`):
   - **170** MITRE ATLAS AI techniques (`ATLAS.yaml`)
   - **884** MITRE ATT&CK Enterprise STIX 2.1 records (**706** full techniques & sub-techniques + **178** APT intrusion sets)
   - **260** AI-DC-filtered CISA KEV vulnerabilities (newest: `CVE-2026-87887`, **260/260 live FIRST.org EPSS**)
   - **16/16** AI-DC CVEs live-verified against **NIST NVD API v2.0** (`nvdVerified: true`, **16/16 live CVSS 3.1 vectors & CPEs**, **16/16 live FIRST.org EPSS** dated `2026-12-07`, factual non-editorialized titles, `CVE-2024-0074` fixed to NVIDIA GPU Display Driver for Linux, WinRAR APT attribution stripped)
   - **Verified Corpus Merkle Root:** `8fbf167440caca4d0c97d795b45212cfb0ffc8cb08fc1f827376622c4a202504` (**1,330 live upstream records**)
3. **Non-Circular Evaluation, Zero-Overlap Blind Generalization & Explicit Provenance (`paper/results.json`):**
   - Zero circular scoring, zero hardcoded baselines, zero spin metrics (`deterministicEvasionRatePct` eliminated).
   - **Headline Generalization — Blind Auto-Generated Unseen KEV & ATT&CK Evaluation (`n=140`, 50 unseen CISA KEVs + 20 unseen MITRE ATT&CK techniques, 0 overlap with curated AI-DC CVEs or developer suites, 100% untuned, SHA-256 `8c3a6fd375c9…`):**
     - **`100.0%` Precision [93.4–100.0] · `77.1%` Recall [66.0–85.4] · `87.1%` F1 · `0.0%` FPR [0.0–5.2]** (`70/70` unseen true claims accepted; `100%` on unseen polarity inversions & OOD hallucinations, `86.7%` on unseen ATT&CK definition swaps; `14/16` residual misses occur on un-enriched KEV entries lacking NVD CVSS 3.1/CPE metadata, empirically quantifying live NVD enrichment lift).
   - **Structured Adversarial Stress Suite (`n=224`, developer-authored, SHA-256 `2465427c5845…`, `72` true / `152` false):**
     - `L1 Flat Regex`: `7.9%` Recall, `16.7%` FPR (`F1 = 13.6%`)
     - `L3 Pure Local DeBERTa-v3-base FEVER/ANLI NLI (ONNX)`: `76.3%` Recall, `0.0%` FPR (`F1 = 86.6%`)
     - `L2 Symbolic + NVD CVSS/CPE (0.16 ms/claim)`: **`94.1%` Recall [89.1–96.9], `0.0%` FPR [0–5.1], `96.9%` F1**
     - **`L4 Production Neuro-Symbolic Hybrid`:** **`99.3%` Recall [96.4–99.9], `100.0%` Precision [97.5–100], `0.0%` FPR [0–5.1], `99.7%` F1** (`1` residual FN `V10-ATTR-183`; `0` FPs)
   - **Adversarial Regression Suite (`n=36`, tracks previously discovered failure modes live via `src/llm/pipeline.ts`):** **`100.0%` Precision [85.7–100], `95.8%` Recall [79.8–99.3], `97.9%` F1, `0.0%` FPR**.
   - **68-Vector Red-Team Dynamic L0–L3 Ablation & Curated Public Advisory Split (`N=18`, developer-curated):** Red-team recall climbs `0.0% (L0)` → `13.5% (L1)` → `34.6% (L2)` → **`94.2% [84.4–98.0%] (L3 V12, F1 97.0%, 0.0% FPR)`**, disclosing **3 external-oracle limits (`5.8%`)** (`RT-SR-01`, `RT-SR-05`, `RT-SR-06`). Curated Public Advisory Split (`N=18`): **`100.0%` Precision, `90.0%` Recall [59.6–98.2], `94.7%` F1, `0.0%` FPR** vs. `25.0%` FPR for flat regex.
4. **Bayesian Scenario Analysis & Paired-World Beta Monte Carlo Sensitivity (`N=2,000` shared-prior worlds):**
   - Framing RAND RRA2849-1 (Nevo et al., 2024) transition priors and control log-odds deltas transparently as scenario assumptions (`seed=20261205`), Pareto-optimal SL5 controls shift 100K-GPU OC5 scenario exfil probability from **`79.08% [78.3–79.9%] (SL1)`** to **`0.64% [0.5–0.8%] (SL5)`** at `$11.20M/yr` and `4.1%` GPU tax.
   - Evaluating **`N = 2,000` independent Paired-World Monte Carlo worlds** (identical baseline + control prior draws per world plus stochastic Beta-sampled exfiltration detection pass probabilities) yields **median risk reduction `119.6×`** and **5th–95th percentile interval `74×–197×`** (max one-way `±50%` Tornado swing `0.75 pp`).

---

## Core Artifacts & Reproducibility

| Artifact | Path / Command | Purpose |
|---|---|---|
| Full Research Paper | [PAPER.md](../PAPER.md) | Complete scientific paper reconciled 100% with `paper/results.json` |
| Standalone Printable Monograph | [AEGIS-SL5-Monograph.html](./AEGIS-SL5-Monograph.html) (`GET /monograph`, `pnpm run build:paper-html`) | Zero-dependency offline Swiss Monograph with 4 inline vector SVG figures |
| Headline Blind Unseen Eval Dataset | [data/blind-nvd-stix-eval.json](../data/blind-nvd-stix-eval.json) (`GET /api/benchmark/blind`) | 140 auto-generated claims over 50 unseen CISA KEVs + 20 unseen ATT&CK techniques (0 overlap, untuned) |
| Structured Adversarial Stress Suite | [data/eval-benchmark-v10.json](../data/eval-benchmark-v10.json) | 224 developer-authored stress claims (72 true, 152 false) for 5-way Symbolic vs. NLI ablation |
| Adversarial Regression Suite | [src/benchmark/generalizationSuite.ts](../src/benchmark/generalizationSuite.ts) (`GET /api/benchmark/generalization`) | 36 live regression probes tracking previously discovered failure modes |
| Curated Public Advisory Dataset | [data/external-advisories-eval.json](../data/external-advisories-eval.json) | 36 curated public advisory claims (18 dev + 18 curated split) |
| One-Command Reproducibility | `pnpm run reproduce:paper` | Single source of truth → `paper/results.json` & `paper/generated-tables.md` |
| Judge Walkthrough & Form Copy | [JUDGE_DEMO_SCRIPT.md](../JUDGE_DEMO_SCRIPT.md) | 105-second live demo script + ready-to-paste submission form answers |
| Machine-Readable APIs | `GET /api/openapi.json`, `/api/benchmark/blind`, `/api/benchmark/v10`, `/api/benchmark/generalization`, `/api/dossiers/search`, `POST /api/sensitivity` | OpenAPI 3.1.0, Blind Eval, V12 NLI Ablation, Regression Suite, SQLite FTS5 & Paired-World Beta Sensitivity |
| Full CI & Production Smoke | `pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke` | Strict TS + Biome (`0` warnings) + tests + Vite/esbuild + live HTTP/SIGTERM smoke |
