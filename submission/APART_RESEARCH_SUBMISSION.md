# Apart Research × Security Level 5 (SL5) — Official Submission Dossier

## Project Title
**AEGIS-SL5: Proof-Carrying Neuro-Symbolic Threat Intelligence & Probabilistic Attack-Graph Engine for Frontier AI Data Centers**

## One-Line Summary
A verifiable threat intelligence and Monte Carlo attack-graph platform that subjects every LLM or deterministic threat claim to a **6-Gate deterministic audit kernel (G1–G6)** anchored in a live SHA-256 Merkle-sealed threat corpus (MITRE ATLAS, ATT&CK STIX 2.1, CISA KEV, NIST NVD 2.0), with cryptographically chained human analyst sign-off and a 68-vector adversarial red-team self-audit.

---

## Why This Matters for Apart Research & SL5

1. **Verifiability Over Vibes ("Human analysts can reliably check and trust"):** Instead of opaque LLM threat reports, every atomic claim carries its verbatim upstream evidence excerpts, official source links, G1–G6 deterministic gate trace, canonical SHA-256 Merkle leaf receipt, and an auditable SQLite WAL + FTS5 human sign-off chain (`BEGIN IMMEDIATE` transactions, `schema_migrations`, live full-text forensic search at `GET /api/dossiers/search`, and `CONFIRMED` / `DISPUTED` / `NEEDS_ESCALATION` reviews). Any 1-byte post-hoc edit is pinpointed offline via `pnpm verify:receipt`.
2. **Real Live Authoritative Corpus (Zero Frozen Fixtures):** Synced live on `2026-12-05T18:15:21Z` (`pnpm sync:intel`):
   - **170** MITRE ATLAS AI techniques (`ATLAS.yaml`)
   - **99** MITRE ATT&CK Enterprise STIX 2.1 records (86 TTPs + 13 nation-state APT groups)
   - **260** AI-DC-filtered CISA KEV vulnerabilities (newest: `CVE-2026-87887`, added `2026-12-03`)
   - **16** curated GPU/AI-DC CVEs cross-checked against live **NIST NVD API v2.0**
   - **Pinned Corpus Merkle Root:** `8e928b1d2e8beeb3755e00f569abea3ff69dcec93f719b5f90e8d63b74ad9022`
3. **Scientific Honesty & Adversarial Self-Audit (V5 → V6 → V7 Hardening):**
   - We built an independent **68-vector adversarial red-team fuzzer** (`pnpm run redteam:gates`) specifically engineered to evade our own G1–G6 gates via citation laundering, wildcard `RAND-SL5` layer masking, prose-only probability/physics smuggling, 50:1 lossless weight compression smuggling, self-loops/subgraph shortcuts, semantic polarity/prior/attribution attacks, and 16 complex benign hard negatives.
   - **Before Hardening (V5):** Caught only **48.1%** of attacks (21/46 deterministic bypasses evaded, 12.5% benign FP rate).
   - **After V6 Hardening:** Closed **100% (46/46)** of mechanical deterministic bypasses (`88.5%` overall detection, `F1 = 93.9%`, `0.0%` benign FP).
   - **After V7 Algorithmic Hardening:** Closed **3 additional semantic bypasses**—G1 deterministic polarity/negation inversion (`RT-SR-02`), G5 physical-Bayesian edge posterior `±0.25` anchoring (`RT-SR-03`), and G2 live ATT&CK STIX 2.1 APT-TTP & sovereign-origin attribution consistency (`RT-SR-04`)—raising overall detection to **94.2% [95% CI: 84.4–98.0%]** (`49/52` caught, `F1 = 97.0%`, **0.0%** benign FP), while **explicitly disclosing the 3 remaining theoretical semantic limits (`5.8%`)** (`RT-SR-01`, `RT-SR-05`, `RT-SR-06`) that require external NLI/CPE/firewall-telemetry oracles and human analyst sign-off.
4. **Quantitative SL5 Engineering Value:**
   - On a 100K-GPU H100/B200 training digital twin under RAND OC5 threat pressure (`N=10,000`, `seed=20261205`), baseline SL3 cyber-only controls yield **`79.57% [78.8–80.3%]`** weight-exfiltration probability (`SL1`).
   - Exact branch-and-bound Pareto optimization selects a 6-control SL5 portfolio (`$10.00M/yr`, `2.2% GPU overhead`) that reduces OC5 weight-exfiltration probability **82×** to **`0.97% [0.8–1.2%]` (`SL5`)**.

---

## Core Artifacts & Reproducibility

| Artifact | Path / Command | Purpose |
|---|---|---|
| Full Research Paper | [PAPER.md](../PAPER.md) | Complete scientific paper with threat model, G1–G6 formalism, V5→V7 tables, and honest limitations |
| Standalone Printable Monograph | [AEGIS-SL5-Monograph.html](./AEGIS-SL5-Monograph.html) (`pnpm run build:paper-html`) | Zero-dependency offline Swiss Monograph HTML/print report with inline vector SVG figures & tables |
| One-Command Reproducibility | `pnpm run reproduce:paper` | Verifies live corpus Merkle root, runs 24-scn ablation + 68-vector red-team + OC5 Monte Carlo → emits `paper/results.json` & `paper/generated-tables.md` |
| Red-Team Gate Fuzzer CLI | `pnpm run redteam:gates` | Standalone 68-vector adversarial evasion & benign hard-negative audit (`94.2%` detection, `0.0%` FP) |
| Live Intel Corpus Sync | `pnpm sync:intel` | Live HTTPS sync from MITRE ATLAS, ATT&CK STIX 2.1, CISA KEV, and NIST NVD 2.0 |
| OpenAPI 3.1.0 & FTS5 Forensic Search | `GET /api/openapi.json` & `GET /api/dossiers/search?q=...` | Machine-readable API contract and sub-millisecond SQLite FTS5 forensic ledger search |
| Offline Receipt Verifier CLI | `pnpm verify:receipt <file.json>` | Independent cryptographic Merkle & human review integrity checker |
| Full CI & Production Smoke | `pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke` | Strict TS + Biome (`0` errors/warnings) + full test suite + Vite/esbuild build + real HTTP/SIGTERM smoke test |

---

## 20-Second Judge Demo Flow (Zero API Keys Required)

1. Run `pnpm build && pnpm start` and open `http://127.0.0.1:3085` (or open standalone [submission/AEGIS-SL5-Monograph.html](./AEGIS-SL5-Monograph.html) offline directly in any browser/PDF viewer).
2. Click **`Run Judge Demo`** in the top-right header (or open `/?demo=1`) to watch live end-to-end execution in `< 1s`:
   - 6-Gate audit catching fabricated CVEs, 12h DNS physics violations, and impossible reverse hops.
   - Live 1-byte Merkle tamper detection pinpointing the exact modified claim.
   - OC5 Monte Carlo risk collapse from `79.57% (SL1)` → `0.97% (SL5)` via Pareto-optimal controls.
3. Visit **`24-Scn Ablation`** to inspect **Figure 1–3**, **Table 1** (24-scenario bootstrap 95% CIs), and **Table 2** (the honest 68-vector Adversarial Red-Team Evasion Audit showing V5 `48.1%` → V7 `94.2%` with the 3 residual theoretical limits disclosed).
4. Visit **`6-Gate Auditor`** and **`Verify Receipt`** to search persisted dossiers via SQLite FTS5, sign off claims as a human analyst, export SARIF/STIX 2.1/Markdown/JSON, and trigger live 1-byte tamper verification.
