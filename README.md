# AEGIS-SL5

**Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Security Level 5 (SL5) AI Data Centers**

> **Apart Research × Security Level 5 (SL5) — Threat Intelligence & Threat Modelling Hackathon**  
> Live Corpus Merkle Root (SHA-256): `92b857db02960b846eebcd58cd0b82cb7d822a27de0c850cd31155614ab8abce` (**1,330 live upstream records**)  
> Research Paper: [PAPER.md](./PAPER.md) · Technical Report: [TECHNICAL_REPORT.md](./TECHNICAL_REPORT.md) · Standalone Offline Monograph: [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) (`GET /monograph`) · Judge Walkthrough Script: [JUDGE_DEMO_SCRIPT.md](./JUDGE_DEMO_SCRIPT.md)

---

## Executive Reconciled Empirical Summary (Single Source of Truth: `paper/results.json`)

All figures below are deterministically reproduced in `< 0.5s` by `pnpm run reproduce:paper` ([paper/results.json](./paper/results.json)) using **non-circular standard metrics (Precision, Recall, F1, FPR, FNR, Wilson 95% CIs)** and **live dynamic gate-subset ablations (L0 → L1 → L2 → L3)**—zero circular Brier-0-on-reject formulas and zero hardcoded historical baselines.

| Evaluation Suite | Dynamic Baseline (L1 Flat Regex / L2 RAG) | **AEGIS-SL5 Full 6-Gate (V9)** | Key Scientific Finding |
|---|---:|---:|---|
| **External Real Advisories — Strictly Held-Out (`N=18`)** | L1 Regex: `20.0%` Rec, `28.6%` F1, **`25.0%` FPR** | **100.0% Prec · 80.0% Rec · 88.9% F1 · 0.0% FPR** | Scoped polarity eliminates `25%` regex FPR on defender negations |
| **External Real Advisories — Dev Split (`N=18`)** | L1 Regex: `20.0%` Rec, `30.8%` F1, `12.5%` FPR | **100.0% Prec · 90.0% Rec · 94.7% F1 · 0.0% FPR** | Catches off-by-one CVEs, paraphrases, nonsense, physics & topology |
| **68-Vector Adversarial Red-Team (Dynamic L0–L3)** | L1 Regex: `13.5%` Rec · L2 Corpus+Tax+Topo: `32.7%` Rec | **100.0% Prec · 92.3% Rec [81.8–97.0] · 96.0% F1 · 0.0% FPR** | `48/52` caught; **4** external-oracle limits honestly disclosed |
| **24-Scenario Structural Ablation** | L2 BM25 RAG + ID: `20.0%` Rec, `33.3%` F1 | **100.0% Prec · 100.0% Rec · 100.0% F1 · 0.0% FPR** | Clean 1-to-1 gate attribution across all 7 violation classes (G1–G5) |
| **100K-GPU OC5 Bayesian Scenario (`N=10,000`)** | Cyber-only SL3: `79.57% [78.8–80.3%] (SL1)` | **0.97% [0.8–1.2%] (`SL5`, `$10.00M`, `2.2% GPU`)** | **82× risk reduction**; Tornado ±50% prior sweep stays in `0.59%–1.44%` |
| **Live SHA-256 Authoritative Corpus** | Truncated static fixtures | **1,330 live upstream records** (170 ATLAS, 706 ATT&CK TTPs, 178 APTs, 260 KEV, 16 NVD CVEs) | Full ATT&CK STIX taxonomy + verbatim NVD 2.0 / CISA KEV text |
| **Automated Engineering & SRE Gate** | — | **82/82 tests · 0 lint/typecheck errors · SQLite WAL + FTS5 + OpenAPI 3.1** | Production-ready (`pnpm test:smoke` verified) |

> **Honest Limitations & External-Oracle Boundaries:** Symbolic deterministic verification cannot replace domain NLI, CPE 2.3 version-range evaluation, external campaign-attribution graphs, or live network-ACL telemetry. We explicitly disclose **4 evaded vectors (`7.7%`)** in the 68-vector suite (`RT-SR-01`, `RT-SR-04`, `RT-SR-05`, `RT-SR-06`) and **2 missed claims** on the strictly held-out external split (`EXT-HO-18` CPE version range and `EXT-HO-12` multi-word nominal paraphrase)—which is precisely why AEGIS-SL5 mandates a cryptographically chained human analyst sign-off ledger. All OC5 Monte Carlo transition priors and control log-odds deltas are explicitly framed as RAND RRA2849-1 (Nevo et al., 2024) scenario modeling assumptions validated via ±50% Tornado sensitivity analysis.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Feeds["Live Authoritative Corpus (1,330 Records · SHA-256 Merkle Tree)"]
        F1["MITRE ATLAS\n(170 Techniques)"]
        F2["Full MITRE ATT&CK STIX 2.1\n(706 TTPs + 178 APTs)"]
        F3["CISA KEV\n(260 AI-DC Vulns)"]
        F4["NIST NVD 2.0\n(Verbatim English CVEs)"]
    end

    subgraph Synthesis["Threat Claim Synthesis"]
        S1["Okapi BM25 Grounded\n(Zero-Key Local)"]
        S2["On-Demand BYOK Frontier LLMs\n(Claude Opus/Sonnet 5.5 · GPT-6.2 · Gemini 4)"]
    end

    subgraph Kernel["6-Gate Deterministic Verification Kernel (Toggleable L0-L3 Ablation)"]
        G1["G1: ID, Scoped Polarity & Grounding"]
        G2["G2: MITRE Stratum & STIX APT-TTP"]
        G3["G3: Directed Graph Reachability"]
        G4["G4: Transfer & Compressibility Physics"]
        G5["G5: Monotonicity & Bayesian Edge Band"]
        G6["G6: Canonical SHA-256 Merkle Receipt"]
        G1 --> G2 --> G3 --> G4 --> G5 --> G6
    end

    subgraph Engine["SL5 Scenario Twin, Tornado Sensitivity & SQLite Ledger"]
        E1["Seeded Monte Carlo & Tornado ±50%\n(100K-GPU Twin, N=10,000)"]
        E2["Exact Branch-and-Bound\nPareto SL5 Optimizer"]
        E3["SQLite WAL + FTS5 Ledger\n(BEGIN IMMEDIATE + Human Sign-Off)"]
        E4["Contracts & Exports\n(SARIF, STIX 2.1, /monograph, OpenAPI 3.1)"]
    end

    Feeds --> Synthesis --> G1
    G6 --> E3
    Feeds --> E1
    E1 --> E2
    E3 --> E4
```

---

## Visual Tour (1440×900 Production Captures)

### 1. Attack Graph Operations Room & SL1–SL5 Defense Posture (`N=10,000`, `79.57% → 0.97%`)
Interactive 5-stratum frontier AI datacenter digital twin with live Yen's K-shortest stealth chains, highest-leverage chokepoints, one-click **`Read Paper / PDF`** (`/monograph`), and **`Run Judge Demo`**.

![AEGIS-SL5 Attack Graph Ops Room](./docs/screenshots/01-ops-attack-graph.png)

### 2. Non-Circular Ablation, Dynamic L0–L3 Gate-Subset Evaluation & Held-Out External Audit
Zero circular Brier scoring and zero hardcoded snapshots—displays Precision, Recall, F1, FPR with Wilson 95% CIs, accurate G1–G5 gate attribution, and live dynamic L0–L3 gate-subset ablation.

![AEGIS-SL5 Non-Circular Ablation & Dynamic V9 Audit](./docs/screenshots/02-ablation-redteam-v7.png)

### 3. Standalone Zero-Dependency Printable Research Monograph (`GET /monograph`)
Compiled directly from `PAPER.md` + `paper/results.json` with 4 inline vector SVG figures (including Held-Out Dynamic Ablation and Tornado ±50% Sensitivity), `@media print` A4 pagination, and **0 external network dependencies**.

![AEGIS-SL5 Standalone Swiss Research Monograph](./docs/screenshots/03-monograph-paper.png)

---

## Quickstart (Zero API Keys Required)

**Requirements:** Node.js `>= 22.5` (native `node:sqlite` WAL + FTS5) and `pnpm`.

```bash
# Install, build, and launch the full-stack production Operations Room
pnpm install --frozen-lockfile && pnpm build && pnpm start
# Open http://127.0.0.1:3085 (or http://127.0.0.1:3085/monograph for the printable paper)
```

### Reproducibility & Verification Commands

```bash
# Reproduce all empirical tables & JSON artifacts (< 0.5s) -> paper/results.json & paper/generated-tables.md
pnpm run reproduce:paper

# Compile zero-dependency printable monograph -> submission/AEGIS-SL5-Monograph.html (4 inline SVGs)
pnpm run build:paper-html

# Run 68-vector Adversarial Red-Team Gate Fuzzer with dynamic L0-L3 ablation
pnpm run redteam:gates

# Re-sync full live MITRE ATLAS, full ATT&CK STIX 2.1, CISA KEV & NIST NVD 2.0 feeds over HTTPS
pnpm sync:intel

# Offline cryptographic Merkle + human-review receipt verification CLI (exit 0 intact, exit 1 tampered)
pnpm verify:receipt <exported-dossier.json>

# On-demand Level 4 BYOK Frontier LLM harness (requires API key; not pre-executed offline)
OPENROUTER_API_KEY=... pnpm benchmark:llm --providers openrouter --models anthropic/claude-opus-5-5,anthropic/claude-sonnet-5-5,openai/gpt-6.2,google/gemini-4

# Full CI & SRE verification gate (typecheck + Biome lint + 82 tests + Vite/esbuild build + HTTP/SIGTERM smoke test)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```

### Machine-Readable API Endpoints
- `GET /monograph` (and `/api/monograph`) — Standalone printable Swiss Research Monograph HTML
- `GET /api/openapi.json` — Live OpenAPI 3.1.0 specification
- `GET /api/dossiers/search?q=NVIDIAScape` — Sub-millisecond SQLite FTS5 forensic ledger search
- `GET /api/external-eval` — Live 36-claim External Public Advisory Dev & Held-Out evaluation
- `POST /api/sensitivity` — Live Tornado ±50% control log-odds & ±25% edge prior sensitivity sweep
- `GET /api/health` & `GET /api/ready` — Liveness, corpus Merkle root, and SQLite WAL + FTS5 readiness checks

---

## One-Click Deployment

Hardened multi-stage non-root [Dockerfile](./Dockerfile) (`node:22-alpine`, `PORT=3085`, persistent SQLite volume `/app/data`, healthcheck `/api/health`) plus ready-to-deploy manifests:
- **Fly.io:** [fly.toml](./fly.toml) · **Render:** [render.yaml](./render.yaml) · **Docker:** `docker build -t aegis-sl5 . && docker run -p 3085:3085 -v aegis_data:/app/data aegis-sl5`
