# AEGIS-SL5

**Proof-Carrying Neuro-Symbolic Threat Intelligence & Probabilistic Attack-Graph Engine for Security Level 5 (SL5) AI Data Centers**

> **Apart Research × Security Level 5 (SL5) — Threat Intelligence & Threat Modelling Hackathon**  
> Live Corpus Merkle Root (SHA-256): `8e928b1d2e8beeb3755e00f569abea3ff69dcec93f719b5f90e8d63b74ad9022`  
> Full Research Paper: [PAPER.md](./PAPER.md) · Standalone Offline Monograph: [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) (served live at `GET /monograph`) · Judge Walkthrough Script: [JUDGE_DEMO_SCRIPT.md](./JUDGE_DEMO_SCRIPT.md)

---

## Executive V7 Empirical Summary

All figures below are deterministically reproduced in `< 0.25s` by `pnpm run reproduce:paper` ([paper/results.json](./paper/results.json)) using a non-circular ground-truth oracle (`src/benchmark/oracle.ts`) and an independent **68-vector adversarial red-team gate fuzzer** (`pnpm run redteam:gates`).

| Evaluation Dimension | Baseline / Pre-Hardening | **AEGIS-SL5 (V7 Hardened)** | Empirical Gain |
|---|---:|---:|---:|
| **68-Vector Red-Team Detection (52 attacks)** | 48.1% [35.1–61.3%] (V5) | **94.2% [84.4–98.0%]** (`49/52`) | **+46.1 pp** (non-overlapping CI) |
| **Red-Team Benign Hard-Negative FP (16 true)** | 12.5% [3.5–36.0%] (2/16) | **0.0% [0.0–19.4%]** (`0/16`) | **−12.5 pp** (`F1 = 97.0%`) |
| **24-Scenario Ablation Hallucination Catch** | 20.0% [0–50%] (L2 BM25 RAG + ID) | **100.0% [100–100%]** (`0.0%` FP) | **+80.0 pp** |
| **24-Scenario Brier Calibration Error ↓** | 0.1779 [0.0673–0.3142] (L2 RAG) | **0.0286 [0.0153–0.0462]** | **6.2× lower error** |
| **100K-GPU OC5 Weight-Exfil Risk (`N=10,000`)** | 79.57% [78.8–80.3%] (`SL1`, cyber-only) | **0.97% [0.8–1.2%]** (`SL5`, `$10.00M`, `2.2% GPU`) | **82× risk reduction** |
| **Live SHA-256 Authoritative Corpus** | Static / unverified LLM memory | **545 live upstream records** (170 ATLAS, 99 ATT&CK, 260 KEV, 16 NVD AI-DC CVEs) | **Merkle-sealed on boot** |
| **Automated Quality & SRE Gate** | — | **78/78 tests · 0 lint/typecheck errors · SQLite WAL + FTS5 + OpenAPI 3.1** | Production-ready |

> **Scientific Honesty Disclosure:** V7 closes polarity/negation flips (`RT-SR-02`, G1), physical-Bayesian edge posterior drift (`RT-SR-03`, G5), and live STIX APT/sovereign attribution mismatches (`RT-SR-04`, G2). We explicitly preserve and document the **3 remaining theoretical semantic evasion limits (`5.8%`)**—`RT-SR-01` (physical silicon-melt impact fabrication), `RT-SR-05` (`runc 1.2.4` CPE version-range falsification), and `RT-SR-06` (zero-outbound-route policy contradiction)—which require external NLI, CPE 2.3, or live firewall telemetry oracles and therefore motivate AEGIS-SL5's cryptographically chained human analyst sign-off ledger.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Feeds["Live Authoritative Corpus (SHA-256 Merkle Tree)"]
        F1["MITRE ATLAS\n(170 Techniques)"]
        F2["MITRE ATT&CK STIX 2.1\n(86 TTPs + 13 APTs)"]
        F3["CISA KEV\n(260 AI-DC Vulns)"]
        F4["NIST NVD 2.0\n(16 GPU/AI-DC CVEs)"]
    end

    subgraph Synthesis["Threat Claim Synthesis"]
        S1["Okapi BM25 Grounded\n(Zero-Key Local)"]
        S2["BYOK Frontier LLMs\n(OpenRouter / OpenAI / Anthropic / Gemini)"]
    end

    subgraph Kernel["6-Gate Deterministic Verification Kernel"]
        G1["G1: Source & Polarity"]
        G2["G2: MITRE Layer & STIX APT"]
        G3["G3: Graph Reachability"]
        G4["G4: Shannon / Exfil Physics"]
        G5["G5: Kolmogorov & Bayesian Edge"]
        G6["G6: SHA-256 Merkle Receipt"]
        G1 --> G2 --> G3 --> G4 --> G5 --> G6
    end

    subgraph Engine["SL5 Probabilistic Digital Twin & Ledger"]
        E1["Monte Carlo & Yen's K-Paths\n(Mulberry32 Seeded, 100K-GPU Twin)"]
        E2["Exact Branch-and-Bound\nPareto SL5 Optimizer"]
        E3["SQLite WAL + FTS5 Ledger\n(BEGIN IMMEDIATE + Human Sign-Off)"]
        E4["Exports & Contracts\n(SARIF, STIX 2.1, /monograph, OpenAPI 3.1)"]
    end

    Feeds --> Synthesis --> G1
    G6 --> E3
    Feeds --> E1
    E1 --> E2
    E3 --> E4
```

---

## Visual Tour (1440×900 Production Captures)

### 1. Attack Graph Operations Room & SL1–SL5 Defense Posture
Interactive 5-stratum frontier AI datacenter digital twin (100K-GPU H100/B200 training supercluster, sovereign inference fleet, air-gapped SL5 vault, or custom JSON/YAML import) with live Yen's K-shortest stealth chains, highest-leverage chokepoints, one-click **`Read Paper / PDF`** (`/monograph`), and **`Run Judge Demo`**.

![AEGIS-SL5 Attack Graph Ops Room](./docs/screenshots/01-ops-attack-graph.png)

### 2. 68-Vector Adversarial Red-Team Gate Audit (V5 → V7) & 24-Scenario Ablation
Independent non-circular evaluation proving V5 (`48.1%`, `12.5%` FP) → V7 (`94.2% [84.4–98.0%]`, `0.0%` FP, `F1 = 97.0%`) with full transparency on the 3 open theoretical semantic limits.

![AEGIS-SL5 V7 Red-Team Audit & Ablation](./docs/screenshots/02-ablation-redteam-v7.png)

### 3. Standalone Zero-Dependency Printable Research Monograph (`GET /monograph`)
Compiled directly from `PAPER.md` + `paper/results.json` with inline vector SVG figures, `@media print` A4 pagination, and **0 external network dependencies**.

![AEGIS-SL5 Standalone Swiss Research Monograph](./docs/screenshots/03-monograph-paper.png)

---

## Quickstart (Zero API Keys Required)

**Requirements:** Node.js `>= 22.5` (native `node:sqlite` WAL + FTS5) and `pnpm`.

```bash
# 1. Install, build, and launch the full-stack production Operations Room
pnpm install --frozen-lockfile && pnpm build && pnpm start
# Open http://127.0.0.1:3085 (or http://127.0.0.1:3085/monograph for the printable paper)
```

### Reproducibility & Verification Commands

```bash
# Reproduce all empirical tables & JSON artifacts (< 0.25s) -> paper/results.json & paper/generated-tables.md
pnpm run reproduce:paper

# Compile zero-dependency printable monograph -> submission/AEGIS-SL5-Monograph.html
pnpm run build:paper-html

# Run 68-vector Adversarial Red-Team Gate Fuzzer independently
pnpm run redteam:gates

# Re-sync live upstream MITRE ATLAS, ATT&CK STIX 2.1, CISA KEV & NIST NVD 2.0 feeds over HTTPS
pnpm sync:intel

# Offline cryptographic Merkle + human-review receipt verification CLI (exit 0 intact, exit 1 tampered)
pnpm verify:receipt <exported-dossier.json>

# Full Staff/SRE CI gate (typecheck + Biome lint + 78 tests + Vite/esbuild build + HTTP/SIGTERM smoke test)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```

### Machine-Readable API Endpoints
- `GET /monograph` (and `/api/monograph`) — Standalone printable Swiss Intelligence Monograph HTML
- `GET /api/openapi.json` — Live OpenAPI 3.1.0 specification
- `GET /api/dossiers/search?q=NVIDIAScape` — Sub-millisecond SQLite FTS5 forensic ledger search
- `GET /api/health` & `GET /api/ready` — Liveness, corpus Merkle root, and SQLite WAL + FTS5 readiness checks

---

## One-Click Deployment

AEGIS-SL5 ships with a hardened multi-stage non-root [Dockerfile](./Dockerfile) (`node:22-alpine`, `PORT=3085`, persistent SQLite volume at `/app/data`, healthcheck on `/api/health`) and ready-to-deploy manifests:

- **Fly.io:** [fly.toml](./fly.toml) (`fly launch --copy-config --yes`)
- **Render:** [render.yaml](./render.yaml) (Blueprint deploy with persistent `/app/data` disk)
- **Docker:** `docker build -t aegis-sl5 . && docker run -p 3085:3085 -v aegis_data:/app/data aegis-sl5`

---

## Repository Map
- [PAPER.md](./PAPER.md) — Full Apart Research × SL5 scientific paper
- [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) — Standalone offline printable monograph with inline SVG figures
- [submission/APART_RESEARCH_SUBMISSION.md](./submission/APART_RESEARCH_SUBMISSION.md) — Official Apart Research submission dossier
- [JUDGE_DEMO_SCRIPT.md](./JUDGE_DEMO_SCRIPT.md) — 90–120s second-by-second judge walkthrough & submission form copy
- [ARCHITECTURE.md](./ARCHITECTURE.md) — Formal mathematical, Bayesian & cryptographic specification
