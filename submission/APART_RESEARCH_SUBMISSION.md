# Apart Research × Security Level 5 (SL5) — Official Submission Dossier

## Project Title
**AEGIS-SL5: Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Frontier AI Data Centers**

## One-Line Summary
An open-source, receipt-backed threat intelligence and SL5 scenario-modeling platform whose production pipeline (`src/llm/pipeline.ts`) audits every atomic claim via a **Two-Tier 6-Gate Verification Kernel (Compositional Polarity Parity + Live NVD 2.0 CVSS 3.1 / Dynamic CPE + Sentence-Level Local ONNX `Xenova/DeBERTa-v3-base-mnli-fever-anli`, G1–G6)** anchored in **1,330 live SHA-256 Merkle-sealed MITRE/CISA/NVD/FIRST.org EPSS records**, with transactional SQLite WAL + FTS5 human sign-off and `N=2,000` Paired-World Monte Carlo sensitivity.

---

## Why This Matters for Apart Research & SL5

1. **Verifiability Over Vibes ("Human analysts can reliably check and trust"):** Every atomic claim carries verbatim upstream MITRE/CISA/NVD descriptions, live CVSS 3.1 vectors & CPEs, live FIRST.org EPSS probabilities, official URLs, G1–G6 gate traces, canonical SHA-256 Merkle leaf receipts, and a cryptographically chained SQLite WAL + FTS5 human sign-off ledger (`BEGIN IMMEDIATE` transactions, `schema_migrations`, live FTS5 search at `GET /api/dossiers/search`). Any 1-byte tamper is pinpointed offline via `pnpm verify:receipt`.
2. **100% Live Authoritative Corpus (Zero Editorialized Titles, Zero Hand-Written CVE Summaries or Hardcoded EPSS):** Synced live on `2026-12-07T21:25:02.867Z` (`pnpm sync:intel`):
   - **170** MITRE ATLAS AI techniques (`ATLAS.yaml`)
   - **884** MITRE ATT&CK Enterprise STIX 2.1 records (**706** full techniques & sub-techniques + **178** APT intrusion sets)
   - **260** AI-DC-filtered CISA KEV vulnerabilities (newest: `CVE-2026-87887`, **260/260 live FIRST.org EPSS**)
   - **16/16** AI-DC CVEs live-verified against **NIST NVD API v2.0** (`nvdVerified: true`, **16/16 live CVSS 3.1 vectors & CPEs**, **16/16 live FIRST.org EPSS** dated `2026-12-07`, factual non-editorialized titles, `CVE-2024-0074` fixed to NVIDIA GPU Display Driver for Linux, WinRAR APT attribution stripped)
   - **Verified Corpus Merkle Root:** `8fbf167440caca4d0c97d795b45212cfb0ffc8cb08fc1f827376622c4a202504` (**1,330 live upstream records**)
3. **Non-Circular Evaluation, Explicit Dataset Provenance & Live Production NLI (`paper/results.json`):**
   - Zero circular scoring, zero hardcoded baselines, zero spin metrics (`deterministicEvasionRatePct` eliminated).
   - **Structured Stress & Paraphrase Ablation Suite (`n=224`, developer-constructed, SHA-256 `2465427c5845…`, `72` true / `152` false):**
     - `L1 Flat Regex`: `7.9%` Recall, `16.7%` FPR (`F1 = 13.6%`)
     - `L3 Pure Local DeBERTa-v3-base FEVER/ANLI NLI (ONNX)`: `73.7%` Recall, `1.4%` FPR (`F1 = 84.5%`)
     - `L2 Compositional + NVD CVSS/CPE (0.15 ms/claim)`: **`94.7%` Recall [90.0–97.3], `0.0%` FPR [0–5.1], `97.3%` F1**
     - **`L4 Production Hybrid (Compositional + CVSS/CPE + DeBERTa-FEVER-ANLI)`:** **`98.7%` Recall [95.3–99.6], `99.3%` Precision, `1.4%` FPR [0.3–7.5], `99.0%` F1** (`2` residual FNs `V10-NEG-124`, `V10-ATTR-183`; `1` residual FP `V10-TRUE-062`)
   - **Explicit Production Generalization Probe Suite (`n=36`, executed live via `src/llm/pipeline.ts`):** **`100.0%` Precision [86.2–100], `100.0%` Recall [86.2–100], `100.0%` F1, `0.0%` FPR** across plain ATT&CK (`T1078` Slurm), incidental & double negations, unseen epistemic/degree negations, surreal/benign rewrites, CVSS `AV`/`PR`/`C`/`I` checks, and dynamic CPE product swaps.
   - **68-Vector Red-Team Dynamic L0–L3 Ablation:** Recall climbs dynamically `0.0% (L0)` → `13.5% (L1)` → `34.6% (L2)` → **`94.2% [84.4–98.0%] (L3 V11, F1 97.0%, 0.0% FPR)`**, disclosing **3 external-oracle limits (`5.8%`)** (`RT-SR-01`, `RT-SR-05`, `RT-SR-06`).
   - **36-Claim External Public Advisory Dataset (Strictly Held-Out `N=18`):** Flat regex (`L1`) suffers **`25.0%` FPR**, whereas V11 reaches **`100.0%` Precision, `90.0%` Recall [59.6–98.2], `94.7%` F1, `0.0%` FPR** (`1` external CPE version-range miss: `EXT-HO-18`).
4. **Bayesian Scenario Analysis & Paired-World Monte Carlo Sensitivity (`N=2,000` shared-prior worlds):**
   - Framing RAND RRA2849-1 (Nevo et al., 2024) transition priors and control log-odds deltas transparently as scenario assumptions (`seed=20261205`), Pareto-optimal SL5 controls shift 100K-GPU OC5 scenario exfil probability from **`79.08% [78.3–79.9%] (SL1)`** to **`0.64% [0.5–0.8%] (SL5)`** at `$11.20M/yr` and `4.1%` GPU tax.
   - Evaluating **`N = 2,000` independent Paired-World Monte Carlo worlds** (identical baseline + control prior draws per world) yields **median risk reduction `117.2×`** and **5th–95th percentile interval `72×–202×`** (max one-way `±50%` Tornado swing `0.75 pp`).

---

## Core Artifacts & Reproducibility

| Artifact | Path / Command | Purpose |
|---|---|---|
| Full Research Paper | [PAPER.md](../PAPER.md) | Complete scientific paper reconciled 100% with `paper/results.json` |
| Standalone Printable Monograph | [AEGIS-SL5-Monograph.html](./AEGIS-SL5-Monograph.html) (`GET /monograph`, `pnpm run build:paper-html`) | Zero-dependency offline Swiss Monograph with 4 inline vector SVG figures |
| Structured Stress & Paraphrase Suite | [data/eval-benchmark-v10.json](../data/eval-benchmark-v10.json) | 224 developer-constructed stress claims (72 true, 152 false) for 5-way Symbolic vs. NLI ablation |
| Production Generalization Suite | [src/benchmark/generalizationSuite.ts](../src/benchmark/generalizationSuite.ts) (`GET /api/benchmark/generalization`) | 36 live production probes covering double/incidental negation, CVSS 3.1, dynamic CPE & DeBERTa-FEVER-ANLI |
| External Advisory Eval Dataset | [data/external-advisories-eval.json](../data/external-advisories-eval.json) | 36 real-world public advisory claims (18 dev + 18 strictly held-out) |
| One-Command Reproducibility | `pnpm run reproduce:paper` | Single source of truth → `paper/results.json` & `paper/generated-tables.md` |
| Judge Walkthrough & Form Copy | [JUDGE_DEMO_SCRIPT.md](../JUDGE_DEMO_SCRIPT.md) | 105-second live demo script + ready-to-paste submission form answers |
| Machine-Readable APIs | `GET /api/openapi.json`, `/api/benchmark/v10`, `/api/benchmark/generalization`, `/api/dossiers/search`, `POST /api/sensitivity` | OpenAPI 3.1.0, V11 NLI Ablation, Generalization Suite, SQLite FTS5 & Paired-World Sensitivity |
| Full CI & Production Smoke | `pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke` | Strict TS + Biome (`0` warnings) + **88/88 tests** + Vite/esbuild + live HTTP/SIGTERM smoke |
