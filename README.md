# AEGIS-SL5

**Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Security Level 5 (SL5) AI Data Centers**

> **Apart Research × Security Level 5 (SL5) — Threat Intelligence & Threat Modelling Hackathon**  
> Live Corpus Merkle Root (SHA-256): `0c1e134650aab0c6750a28bacc876129e89c0ed087d724f90401559c7b6c9f0a` (**1,330 live upstream records · 16/16 live NVD 2.0 · 276 live FIRST.org EPSS**)  
> Research Paper: [PAPER.md](./PAPER.md) · Technical Report: [TECHNICAL_REPORT.md](./TECHNICAL_REPORT.md) · Standalone Offline Monograph: [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) (`GET /monograph`) · Judge Walkthrough Script: [JUDGE_DEMO_SCRIPT.md](./JUDGE_DEMO_SCRIPT.md)

---

## Executive Reconciled Empirical Summary (Single Source of Truth: `paper/results.json`)

All figures below are deterministically reproduced by `pnpm run reproduce:paper` ([paper/results.json](./paper/results.json)) using **non-circular standard metrics (Precision, Recall, F1, FPR, FNR, Wilson 95% CIs)** and **live head-to-head ablations (L0 → L1 → L2 → L3 → L4)**—including a real local zero-key ONNX NLI model (`Xenova/nli-deberta-v3-xsmall`), zero circular scoring, zero hardcoded baselines, and zero spin metrics.

| Evaluation Suite | Dynamic Baseline (L1 Flat Regex / L3 Pure NLI) | **AEGIS-SL5 V10 Two-Tier 6-Gate Kernel** | Key Scientific Finding |
|---|---:|---:|---|
| **Primary: Hash-Frozen `n=224` Benchmark (`72` true, `152` false)** | L1 Regex: `7.9%` Rec, `16.7%` FPR · L3 Pure NLI: `81.6%` Rec, `1.4%` FPR | **L2 Symbolic: `96.7%` Rec · `0.0%` FPR (`0.13 ms`)**<br>**L4 Hybrid NLI: `99.3%` Rec · `1.4%` FPR · `99.3%` F1** | Hybrid Compositional + Local DeBERTa-v3 NLI strictly dominates both symbolic-only & NLI-only |
| **68-Vector Adversarial Red-Team (Dynamic L0–L3)** | L1 Regex: `13.5%` Rec · L2 Corpus+Tax+Topo: `34.6%` Rec | **100.0% Prec · 96.2% Rec [87.0–98.9] · 98.0% F1 · 0.0% FPR** | `50/52` caught; **2** external-oracle limits (`3.8%` evasion) honestly disclosed |
| **External Real Advisories — Strictly Held-Out (`N=18`)** | L1 Regex: `20.0%` Rec, `28.6%` F1, **`25.0%` FPR** | **100.0% Prec · 90.0% Rec · 94.7% F1 · 0.0% FPR** | Compositional scope eliminates `25%` regex FPR on defender negations |
| **External Real Advisories — Dev Split (`N=18`)** | L1 Regex: `20.0%` Rec, `30.8%` F1, `12.5%` FPR | **100.0% Prec · 100.0% Rec · 100.0% F1 · 0.0% FPR** | Catches off-by-one CVEs, paraphrases, nonsense, physics & topology |
| **100K-GPU OC5 Bayesian Scenario (`N=10,000`)** | Cyber-only SL3: `79.08% [78.3–79.9%] (SL1)` | **0.64% [0.5–0.8%] (`SL5`, `$11.20M`, `4.1% GPU`)** | **Joint ±25% Risk-Reduction Interval: `34×–641×`** (point `123.6×`; max Tornado swing `0.75 pp`) |
| **Live SHA-256 Authoritative Corpus** | Truncated static fixtures | **1,330 live upstream records** (170 ATLAS, 706 ATT&CK, 178 APTs, 260 KEV, 16 NVD CVEs) | **16/16 live NVD 2.0 verbatim** + **276 live FIRST.org EPSS (`2026-12-07`)** |
| **Automated Engineering & SRE Gate** | — | **87/87 tests · 0 lint/typecheck errors · SQLite WAL + FTS5 + OpenAPI 3.1** | Production-ready (`pnpm test:smoke` verified; `0` files `≥ 400` LOC in `src/`) |

> **Honest Limitations & External-Oracle Boundaries:** On the hash-frozen `n=224` benchmark, Hybrid Compositional + Local DeBERTa-v3 NLI (`L4`) leaves **1 residual FN** (`V10-NEG-124`, an implicit benign rewrite without explicit negation) and **1 residual FP** (`V10-TRUE-041`, DeBERTa-v3 false contradiction on `T1098`). On the 68-vector red-team suite, **2 external-oracle limits (`3.8%` overall evasion)** remain open (`RT-SR-01` physical silicon-melting impact claim and `RT-SR-05` `runc 1.2.4` CPE version-range falsification; mirrored by `EXT-HO-18` on held-out advisories). All OC5 Monte Carlo transition priors and control log-odds deltas are explicitly framed as RAND RRA2849-1 (Nevo et al., 2024) scenario assumptions evaluated via joint `±25%` prior sweeps (`34×–641×` risk-reduction interval) and `±50%` Tornado sensitivity.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Feeds["Live Authoritative Corpus (1,330 Records · SHA-256 Merkle Tree)"]
        F1["MITRE ATLAS\n(170 Techniques)"]
        F2["Full MITRE ATT&CK STIX 2.1\n(706 TTPs + 178 APTs)"]
        F3["CISA KEV\n(260 AI-DC Vulns · Live EPSS)"]
        F4["NIST NVD 2.0 + FIRST.org EPSS\n(16/16 Live Verbatim CVEs)"]
    end

    subgraph Synthesis["Threat Claim Synthesis"]
        S1["Okapi BM25 Grounded\n(Zero-Key Local)"]
        S2["On-Demand BYOK Frontier LLMs\n(Claude Opus/Sonnet 5.5 · GPT-6.2 · Gemini 4)"]
    end

    subgraph Kernel["Two-Tier 6-Gate Verification Kernel (L0–L4 Ablation)"]
        G1["G1: Compositional Negation-Scope +\nLocal ONNX DeBERTa-v3 NLI"]
        G2["G2: MITRE Stratum & Fail-Closed APT-CVE"]
        G3["G3: Directed Graph Reachability"]
        G4["G4: Transfer & Compressibility Physics"]
        G5["G5: Monotonicity & Bayesian Edge Band"]
        G6["G6: Canonical SHA-256 Merkle Receipt"]
        G1 --> G2 --> G3 --> G4 --> G5 --> G6
    end

    subgraph Engine["SL5 Scenario Twin, Joint Sensitivity & SQLite Ledger"]
        E1["Seeded Monte Carlo & Joint ±25% Sweep\n(100K-GPU Twin, N=10,000)"]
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

### 1. Attack Graph Operations Room & SL1–SL5 Defense Posture (`N=10,000`, `79.08% → 0.64%`, Joint Interval `34×–641×`)
Interactive 5-stratum frontier AI datacenter digital twin with live Yen's K-shortest stealth chains, highest-leverage chokepoints, one-click **`Read Paper / PDF`** (`/monograph`), and **`Run Judge Demo`**.

![AEGIS-SL5 Attack Graph Ops Room](./docs/screenshots/01-ops-attack-graph.png)

### 2. Non-Circular Ablation, Dynamic L0–L3 Gate-Subset Evaluation & Held-Out External Audit
Zero circular Brier scoring, zero spin metrics, and zero hardcoded snapshots—displays Precision, Recall, F1, FPR with Wilson 95% CIs, accurate G1–G5 gate attribution, and live dynamic L0–L3 gate-subset ablation.

![AEGIS-SL5 Non-Circular Ablation & Dynamic V10 Audit](./docs/screenshots/02-ablation-redteam.png)

### 3. Standalone Zero-Dependency Printable Research Monograph (`GET /monograph`)
Compiled directly from `PAPER.md` + `paper/results.json` with 4 inline vector SVG figures (including Primary `n=224` 5-Way Symbolic vs. Local DeBERTa-v3 NLI vs. Hybrid Ablation, Held-Out Dynamic Ablation, Red-Team Family Breakdown, and Joint/Tornado Sensitivity), `@media print` A4 pagination, and **0 external network dependencies**.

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
# Reproduce all V10 empirical tables & JSON artifacts (incl. local ONNX DeBERTa-v3 NLI) -> paper/results.json & paper/generated-tables.md
pnpm run reproduce:paper

# Compile zero-dependency printable monograph -> submission/AEGIS-SL5-Monograph.html (4 inline SVGs)
pnpm run build:paper-html

# Run 68-vector Adversarial Red-Team Gate Fuzzer with dynamic L0-L3 ablation
pnpm run redteam:gates

# Re-sync full live MITRE ATLAS, full ATT&CK STIX 2.1, CISA KEV, 16/16 NIST NVD 2.0 & 276 FIRST.org EPSS feeds over HTTPS
pnpm sync:intel

# Offline cryptographic Merkle + human-review receipt verification CLI (exit 0 intact, exit 1 tampered)
pnpm verify:receipt <exported-dossier.json>

# On-demand Level 4 BYOK Frontier LLM harness (requires API key; not pre-executed offline)
OPENROUTER_API_KEY=... pnpm benchmark:llm --providers openrouter --models anthropic/claude-opus-5-5,anthropic/claude-sonnet-5-5,openai/gpt-6.2,google/gemini-4

# Full CI & SRE verification gate (typecheck + Biome lint + 87 tests + Vite/esbuild build + HTTP/SIGTERM smoke test)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```

### Machine-Readable API Endpoints
- `GET /monograph` (and `/api/monograph`) — Standalone printable Swiss Research Monograph HTML
- `GET /api/openapi.json` — Live OpenAPI 3.1.0 specification
- `GET /api/benchmark/v10?nli=1` — Hash-frozen `n=224` 5-way ablation (Symbolic vs. Local ONNX DeBERTa-v3 NLI vs. Hybrid)
- `GET /api/dossiers/search?q=NVIDIAScape` — Sub-millisecond SQLite FTS5 forensic ledger search
- `GET /api/external-eval` — Live 36-claim External Public Advisory Dev & Held-Out evaluation
- `POST /api/sensitivity` — Live Tornado ±50% control log-odds & Joint ±25% prior sensitivity sweep
- `GET /api/health` & `GET /api/ready` — Liveness, corpus Merkle root, and SQLite WAL + FTS5 readiness checks

---

## One-Click Deployment

Hardened multi-stage non-root [Dockerfile](./Dockerfile) (`node:22-alpine`, `PORT=3085`, persistent SQLite volume `/app/data`, healthcheck `/api/health`) plus ready-to-deploy manifests:
- **Fly.io:** [fly.toml](./fly.toml) · **Render:** [render.yaml](./render.yaml) · **Docker:** `docker build -t aegis-sl5 . && docker run -p 3085:3085 -v aegis_data:/app/data aegis-sl5`
