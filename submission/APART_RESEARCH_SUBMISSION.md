# Apart Research × Security Level 5 (SL5) — Official Submission Dossier

## Project Title
**AEGIS-SL5: Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Frontier AI Data Centers**

## One-Line Summary
An open-source, receipt-backed threat intelligence and SL5 scenario-modeling platform that audits every atomic threat claim via a **6-Gate Deterministic Verification Kernel (G1–G6)** anchored in **1,330 live SHA-256 Merkle-sealed MITRE/CISA/NVD records**, with transactional SQLite WAL + FTS5 human sign-off, dynamic non-circular ablations, strictly held-out real-advisory evaluation, and Tornado ±50% prior sensitivity analysis.

---

## Why This Matters for Apart Research & SL5

1. **Verifiability Over Vibes ("Human analysts can reliably check and trust"):** Every atomic claim carries verbatim upstream MITRE/CISA/NVD descriptions, official URLs, G1–G6 gate traces, canonical SHA-256 Merkle leaf receipts, and a cryptographically chained SQLite WAL + FTS5 human sign-off ledger (`BEGIN IMMEDIATE` transactions, `schema_migrations`, live FTS5 search at `GET /api/dossiers/search`). Any 1-byte tamper is pinpointed offline via `pnpm verify:receipt`.
2. **Complete Live Authoritative Corpus (Zero Whitelist Truncation):** Synced live on `2026-12-07T20:02:26.975Z` (`pnpm sync:intel`):
   - **170** MITRE ATLAS AI techniques (`ATLAS.yaml`)
   - **884** MITRE ATT&CK Enterprise STIX 2.1 records (**706** full techniques & sub-techniques + **178** APT intrusion sets — genuine techniques like `T1110`, `T1557`, `T1098`, `T1021.001` never falsely flagged)
   - **260** AI-DC-filtered CISA KEV vulnerabilities (newest: `CVE-2026-87887`, added `2026-12-03`)
   - **16** AI-DC CVEs populated with verbatim **NIST NVD 2.0** / **CISA KEV** English descriptions
   - **Verified Corpus Merkle Root:** `92b857db02960b846eebcd58cd0b82cb7d822a27de0c850cd31155614ab8abce` (**1,330 live upstream records**)
3. **Non-Circular Scientific Evaluation & Honest Boundaries (Single Source of Truth: `paper/results.json`):**
   - Zero circular Brier-0-on-reject scoring, zero hardcoded historical snapshots, zero self-describing strawman evaluation prompts.
   - **36-Claim External Public Advisory Dataset (`data/external-advisories-eval.json`, 18 Dev + 18 Strictly Held-Out):** On the strictly held-out split (`N=18`), naive flat regex (`L1`) suffers **`25.0%` FPR** on valid defender-visibility negations (`"...that EDR cannot observe"`), whereas V9 clause-scoped polarity + entity grounding reaches **`100.0%` Precision, `80.0%` Recall [49.0–94.3], `88.9%` F1, `0.0%` FPR** (honestly disclosing `EXT-HO-12` multi-word paraphrase miss and `EXT-HO-18` CPE version-range limit).
   - **68-Vector Red-Team Dynamic L0–L3 Gate-Subset Ablation:** Recall climbs dynamically `0.0% (L0)` → `13.5% (L1 Regex)` → `32.7% (L2 Corpus+Taxon+Topo)` → **`92.3% [81.8–97.0%] (L3 V9, F1 96.0%, 0.0% FPR)`**, explicitly disclosing **4 external-oracle limits (`7.7%`)** (`RT-SR-01`, `RT-SR-04`, `RT-SR-05`, `RT-SR-06`).
   - **24-Scenario Structural Ablation:** **`100.0%` Precision, `100.0%` Recall, `100.0%` F1, `0.0%` FPR** vs. `L2` RAG+ID (`20.0%` Recall, `33.3%` F1), with clean 1-to-1 G1–G5 gate attribution.
4. **Bayesian Scenario Analysis & Tornado ±50% Prior Sensitivity:**
   - Framing RAND RRA2849-1 (Nevo et al., 2024) transition priors and control log-odds deltas transparently as scenario assumptions (`N=10,000, seed=20261205`), Pareto-optimal SL5 controls reduce 100K-GPU OC5 scenario exfil probability **82×** from **`79.57% [78.8–80.3%] (SL1)`** to **`0.97% [0.8–1.2%] (SL5)`** at `$10.00M/yr` and `2.2%` GPU tax.
   - Perturbing every active control's log-odds prior by `±50%` and baseline OC5 edge priors by `±25%` (`POST /api/sensitivity`) keeps scenario breach risk bounded in **`0.59%–1.44%`** (max swing `0.84 pp`).

---

## Core Artifacts & Reproducibility

| Artifact | Path / Command | Purpose |
|---|---|---|
| Full Research Paper | [PAPER.md](../PAPER.md) | Complete scientific paper reconciled 100% with `paper/results.json` |
| Standalone Printable Monograph | [AEGIS-SL5-Monograph.html](./AEGIS-SL5-Monograph.html) (`GET /monograph`, `pnpm run build:paper-html`) | Zero-dependency offline Swiss Monograph with 4 inline vector SVG figures |
| External Advisory Eval Dataset | [data/external-advisories-eval.json](../data/external-advisories-eval.json) | 36 real-world public advisory claims (18 dev + 18 strictly held-out) |
| One-Command Reproducibility | `pnpm run reproduce:paper` | Single source of truth → `paper/results.json` & `paper/generated-tables.md` |
| Judge Walkthrough & Form Copy | [JUDGE_DEMO_SCRIPT.md](../JUDGE_DEMO_SCRIPT.md) | 105-second live demo script + ready-to-paste submission form answers |
| Machine-Readable APIs | `GET /api/openapi.json`, `/api/dossiers/search`, `/api/external-eval`, `POST /api/sensitivity` | OpenAPI 3.1.0, SQLite FTS5, Held-Out Eval & Tornado Sensitivity |
| Full CI & Production Smoke | `pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke` | Strict TS + Biome (`0` warnings) + **82/82 tests** + Vite/esbuild + live HTTP/SIGTERM smoke |
