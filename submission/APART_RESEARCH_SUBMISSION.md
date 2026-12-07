# Apart Research × Security Level 5 (SL5) — Official Submission Dossier

## Project Title
**AEGIS-SL5: Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Frontier AI Data Centers**

## One-Line Summary
An open-source, receipt-backed threat intelligence and SL5 scenario-modeling platform that audits every atomic threat claim via a **Two-Tier 6-Gate Verification Kernel (Compositional Symbolic + Real Local ONNX DeBERTa-v3 NLI, G1–G6)** anchored in **1,330 live SHA-256 Merkle-sealed MITRE/CISA/NVD/FIRST.org EPSS records**, with transactional SQLite WAL + FTS5 human sign-off, a hash-frozen `n=224` 5-way ablation benchmark, strictly held-out real-advisory evaluation, and Joint ±25% / Tornado ±50% prior sensitivity analysis.

---

## Why This Matters for Apart Research & SL5

1. **Verifiability Over Vibes ("Human analysts can reliably check and trust"):** Every atomic claim carries verbatim upstream MITRE/CISA/NVD descriptions, live FIRST.org EPSS probabilities, official URLs, G1–G6 gate traces, canonical SHA-256 Merkle leaf receipts, and a cryptographically chained SQLite WAL + FTS5 human sign-off ledger (`BEGIN IMMEDIATE` transactions, `schema_migrations`, live FTS5 search at `GET /api/dossiers/search`). Any 1-byte tamper is pinpointed offline via `pnpm verify:receipt`.
2. **100% Live Authoritative Corpus (Zero Hand-Written CVE Summaries or Unsupported Attribution):** Synced live on `2026-12-07T20:35:54.245Z` (`pnpm sync:intel`):
   - **170** MITRE ATLAS AI techniques (`ATLAS.yaml`)
   - **884** MITRE ATT&CK Enterprise STIX 2.1 records (**706** full techniques & sub-techniques + **178** APT intrusion sets)
   - **260** AI-DC-filtered CISA KEV vulnerabilities (newest: `CVE-2026-87887`, **260/260 live FIRST.org EPSS**)
   - **16/16** AI-DC CVEs live-verified against **NIST NVD API v2.0** (`nvdVerified: true`, **16/16 live FIRST.org EPSS** dated `2026-12-07`, `CVE-2024-0074` fixed to NVIDIA GPU Display Driver for Linux, WinRAR APT attribution stripped)
   - **Verified Corpus Merkle Root:** `0c1e134650aab0c6750a28bacc876129e89c0ed087d724f90401559c7b6c9f0a` (**1,330 live upstream records**)
3. **Non-Circular Scientific Evaluation & Head-to-Head Symbolic vs. Local NLI Ablation (Single Source of Truth: `paper/results.json`):**
   - Zero circular Brier scoring, zero hardcoded historical snapshots, zero spin metrics (`deterministicEvasionRatePct` eliminated).
   - **Primary Hash-Frozen `n=224` Benchmark (`data/eval-benchmark-v10.json`, SHA-256 `2465427c5845…`, `72` true / `152` false):**
     - `L1 Flat Regex`: `7.9%` Recall, `16.7%` FPR (`F1 = 13.6%`)
     - `L3 Pure Local DeBERTa-v3-xsmall NLI (ONNX)`: `81.6%` Recall, `1.4%` FPR (`F1 = 89.5%`)
     - `L2 Compositional-Scope Symbolic (0.13 ms/claim)`: **`96.7%` Recall [92.5–98.6], `0.0%` FPR [0–5.1], `98.3%` F1**
     - **`L4 Hybrid Compositional + Local DeBERTa-v3 NLI (34.7 ms/claim)`:** **`99.3%` Recall [96.4–99.9], `99.3%` Precision, `1.4%` FPR [0.3–7.5], `99.3%` F1** (`1` residual FN `V10-NEG-124`, `1` residual FP `V10-TRUE-041`)
   - **68-Vector Red-Team Dynamic L0–L3 Gate-Subset Ablation:** Recall climbs dynamically `0.0% (L0)` → `13.5% (L1 Regex)` → `34.6% (L2)` → **`96.2% [87.0–98.9%] (L3 V10, F1 98.0%, 0.0% FPR)`**, explicitly disclosing **2 external-oracle limits (`3.8%` evasion)** (`RT-SR-01`, `RT-SR-05`).
   - **36-Claim External Public Advisory Dataset (`data/external-advisories-eval.json`, Strictly Held-Out `N=18`):** Flat regex (`L1`) suffers **`25.0%` FPR** on valid defender-visibility negations, whereas V10 reaches **`100.0%` Precision, `90.0%` Recall [59.6–98.2], `94.7%` F1, `0.0%` FPR** (`1` external CPE version-range miss: `EXT-HO-18`).
4. **Bayesian Scenario Analysis & Joint Monte Carlo Prior Sensitivity:**
   - Framing RAND RRA2849-1 (Nevo et al., 2024) transition priors and control log-odds deltas transparently as scenario assumptions (`N=10,000, seed=20261205`), Pareto-optimal SL5 controls shift 100K-GPU OC5 scenario exfil probability from **`79.08% [78.3–79.9%] (SL1)`** to **`0.64% [0.5–0.8%] (SL5)`** at `$11.20M/yr` and `4.1%` GPU tax.
   - Simultaneously perturbing baseline OC5 edge priors (`±25%`) and all active control log-odds (`±25%`) yields a **Joint Monte Carlo Risk-Reduction Interval of `34×–641×`** (point estimate `123.6×`; SL5 breach interval `0.13%–2.19%`), with max one-way `±50%` Tornado swing `0.75 pp`.

---

## Core Artifacts & Reproducibility

| Artifact | Path / Command | Purpose |
|---|---|---|
| Full Research Paper | [PAPER.md](../PAPER.md) | Complete scientific paper reconciled 100% with `paper/results.json` |
| Standalone Printable Monograph | [AEGIS-SL5-Monograph.html](./AEGIS-SL5-Monograph.html) (`GET /monograph`, `pnpm run build:paper-html`) | Zero-dependency offline Swiss Monograph with 4 inline vector SVG figures |
| Hash-Frozen V10 Primary Benchmark | [data/eval-benchmark-v10.json](../data/eval-benchmark-v10.json) | 224 leak-free unseen claims (72 true, 152 false) for 5-way Symbolic vs. NLI ablation |
| External Advisory Eval Dataset | [data/external-advisories-eval.json](../data/external-advisories-eval.json) | 36 real-world public advisory claims (18 dev + 18 strictly held-out) |
| One-Command Reproducibility | `pnpm run reproduce:paper` | Single source of truth → `paper/results.json` & `paper/generated-tables.md` |
| Judge Walkthrough & Form Copy | [JUDGE_DEMO_SCRIPT.md](../JUDGE_DEMO_SCRIPT.md) | 105-second live demo script + ready-to-paste submission form answers |
| Machine-Readable APIs | `GET /api/openapi.json`, `/api/benchmark/v10`, `/api/dossiers/search`, `/api/external-eval`, `POST /api/sensitivity` | OpenAPI 3.1.0, V10 NLI Ablation, SQLite FTS5, Held-Out Eval & Joint Sensitivity |
| Full CI & Production Smoke | `pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke` | Strict TS + Biome (`0` warnings) + **87/87 tests** + Vite/esbuild + live HTTP/SIGTERM smoke |
