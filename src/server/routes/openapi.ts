import type { Hono } from 'hono';

const OPENAPI_31_SPEC = {
  openapi: '3.1.0',
  info: {
    title: 'AEGIS-SL5 Threat Intelligence & Attack-Graph API',
    version: '2.0.0',
    summary: 'Proof-carrying neuro-symbolic threat intelligence, 6-Gate claim verification, SQLite FTS5 forensic ledger, and RAND SL1–SL5 Monte Carlo attack-graph engine.',
    license: { name: 'MIT' },
  },
  servers: [{ url: 'http://127.0.0.1:3085', description: 'Local AEGIS-SL5 Engine' }],
  tags: [
    { name: 'Observability', description: 'Health, readiness, and OpenAPI schema discovery' },
    { name: 'Digital Twins & Simulation', description: 'AI datacenter topologies, Monte Carlo simulation, and Pareto SL5 optimizer' },
    { name: 'Threat Corpus', description: 'Live SHA-256 Merkle-sealed MITRE ATLAS, ATT&CK, CISA KEV, and NVD 2.0 corpus' },
    { name: '6-Gate Auditor & Ledger', description: 'Proof-carrying verification, SQLite FTS5 forensic search, human sign-off, and Merkle receipts' },
    { name: 'Empirical Benchmarks', description: '24-scenario structural ablation and 68-vector adversarial red-team gate fuzzer' },
  ],
  paths: {
    '/api/health': {
      get: {
        tags: ['Observability'],
        summary: 'Service health, SQLite WAL & FTS5 schema version, and live corpus Merkle root',
        responses: { '200': { description: 'Healthy service telemetry JSON' } },
      },
    },
    '/api/ready': {
      get: {
        tags: ['Observability'],
        summary: 'Kubernetes/Docker readiness probe verifying SQLite ping and corpus Merkle integrity',
        responses: { '200': { description: 'Ready' }, '503': { description: 'Not ready' } },
      },
    },
    '/api/openapi.json': {
      get: {
        tags: ['Observability'],
        summary: 'Machine-readable OpenAPI 3.1.0 contract for AEGIS-SL5',
        responses: { '200': { description: 'OpenAPI 3.1 JSON document' } },
      },
    },
    '/api/architectures': {
      get: {
        tags: ['Digital Twins & Simulation'],
        summary: 'List built-in and custom SQLite AI datacenter topologies, SL4/SL5 controls, and exfil channels',
        responses: { '200': { description: 'Topologies and defense catalog' } },
      },
    },
    '/api/architectures/import': {
      post: {
        tags: ['Digital Twins & Simulation'],
        summary: 'Validate and persist a custom JSON/YAML AI datacenter topology in SQLite',
        responses: { '201': { description: 'Imported custom architecture' }, '400': { description: 'Validation error' } },
      },
    },
    '/api/architectures/{id}': {
      delete: {
        tags: ['Digital Twins & Simulation'],
        summary: 'Delete a custom SQLite datacenter topology',
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '200': { description: 'Deleted' }, '404': { description: 'Not found' } },
      },
    },
    '/api/simulate': {
      post: {
        tags: ['Digital Twins & Simulation'],
        summary: 'Run deterministic Mulberry32 Monte Carlo attack-graph & exfiltration physics simulation',
        responses: { '200': { description: 'SimulationResult with Wilson 95% CI, TTWE, and chokepoints' } },
      },
    },
    '/api/optimize': {
      post: {
        tags: ['Digital Twins & Simulation'],
        summary: 'Exact branch-and-bound Pareto SL5 defense portfolio optimizer',
        responses: { '200': { description: 'OptimizationResult with Pareto frontier and recommended SL5 stack' } },
      },
    },
    '/api/intel/corpus': {
      get: {
        tags: ['Threat Corpus'],
        summary: 'Browse or run Okapi BM25 retrieval over live verified MITRE ATLAS, ATT&CK, CISA KEV, and NVD CVEs',
        parameters: [
          { name: 'q', in: 'query', schema: { type: 'string' } },
          { name: 'source', in: 'query', schema: { type: 'string' } },
        ],
        responses: { '200': { description: 'Corpus manifest and records or BM25 hits' } },
      },
    },
    '/api/intel/sync': {
      post: {
        tags: ['Threat Corpus'],
        summary: 'Live HTTPS sync against MITRE ATLAS, ATT&CK STIX 2.1, CISA KEV, and NIST NVD 2.0',
        responses: { '200': { description: 'Updated Merkle root and manifests' }, '502': { description: 'Upstream sync error' } },
      },
    },
    '/api/analyze': {
      post: {
        tags: ['6-Gate Auditor & Ledger'],
        summary: 'Synthesize or ingest atomic threat claims, run 6-Gate verification (G1–G6), and persist to SQLite WAL + FTS5',
        responses: { '200': { description: 'Proof-carrying ThreatDossier with Merkle receipts' } },
      },
    },
    '/api/dossiers': {
      get: {
        tags: ['6-Gate Auditor & Ledger'],
        summary: 'List persisted ThreatDossiers from SQLite WAL ledger',
        parameters: [{ name: 'limit', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 100 } }],
        responses: { '200': { description: 'Dossier list items' } },
      },
    },
    '/api/dossiers/search': {
      get: {
        tags: ['6-Gate Auditor & Ledger'],
        summary: 'Sub-millisecond SQLite FTS5 forensic full-text search across dossiers, atomic claims, and CVE/MITRE IDs',
        parameters: [
          { name: 'q', in: 'query', required: true, schema: { type: 'string' } },
          { name: 'limit', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 50 } },
        ],
        responses: { '200': { description: 'FTS5 ranked hits with highlighted snippets and latency' } },
      },
    },
    '/api/dossiers/{id}': {
      get: {
        tags: ['6-Gate Auditor & Ledger'],
        summary: 'Retrieve a full persisted ThreatDossier including chained human analyst reviews',
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '200': { description: 'ThreatDossier JSON' }, '404': { description: 'Not found' } },
      },
    },
    '/api/dossiers/{id}/reviews': {
      post: {
        tags: ['6-Gate Auditor & Ledger'],
        summary: 'Record a cryptographically chained human analyst claim review inside an atomic SQLite transaction',
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '201': { description: 'Persisted AnalystClaimReview and updated dossier' } },
      },
    },
    '/api/dossiers/{id}/signoff': {
      post: {
        tags: ['6-Gate Auditor & Ledger'],
        summary: 'Finalize executive dossier sign-off with SHA-256 signedBundleHash',
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '200': { description: 'Signed ThreatDossier' } },
      },
    },
    '/api/verify/dossier': {
      post: {
        tags: ['6-Gate Auditor & Ledger'],
        summary: 'Independently verify leaf hashes, Merkle inclusion proofs, review hashes, and signed bundle integrity',
        responses: { '200': { description: 'DossierIntegrityReport pinpointing any 1-byte tamper' } },
      },
    },
    '/api/export': {
      post: {
        tags: ['6-Gate Auditor & Ledger'],
        summary: 'Export verified audit bundle as SARIF 2.1.0, STIX 2.1, Markdown, or JSON',
        responses: { '200': { description: 'Serialized export payload' } },
      },
    },
    '/api/benchmark': {
      get: {
        tags: ['Empirical Benchmarks'],
        summary: 'Run 24-scenario non-circular structural ablation with 1,000x seeded bootstrap 95% CIs',
        responses: { '200': { description: 'BenchmarkReport and run history' } },
      },
    },
    '/api/benchmark/third-party-blind': {
      get: {
        tags: ['Empirical Benchmarks'],
        summary: 'Run Independent Third-Party Paraphrased Blind Benchmark (n=150, frozen commit 6196c9d, evaluated unmodified & untuned against V13 verifier commit 657a772)',
        responses: { '200': { description: 'ThirdPartyBlindEvalReport with verified SHA-256, precision, recall, F1, FPR, Wilson 95% CIs, and per-category breakdown' } },
      },
    },
    '/api/benchmark/blind': {
      get: {
        tags: ['Empirical Benchmarks'],
        summary: 'Run Auto-Generated KEV/ATT&CK Template Evaluation (n=140, 50 unseen KEVs + 20 unseen ATT&CK techniques, zero overlap with curated AI-DC CVEs)',
        responses: { '200': { description: 'BlindEvalReport with precision, recall, F1, FPR, Wilson 95% CIs, and per-family breakdown' } },
      },
    },
    '/api/benchmark/v10': {
      get: {
        tags: ['Empirical Benchmarks'],
        summary: 'Run Structured Adversarial Stress Suite (n=224, developer-authored) across 5 verifier tiers (L0 Raw, L1 Regex, L2 Compositional + CVSS/CPE, L3 Local DeBERTa-FEVER-ANLI, L4 Production Neuro-Symbolic Hybrid)',
        parameters: [{ name: 'nli', in: 'query', schema: { type: 'string', enum: ['0', '1'] } }],
        responses: { '200': { description: 'V10BenchmarkReport with 5-way ablation and Wilson 95% CIs' } },
      },
    },
    '/api/benchmark/generalization': {
      get: {
        tags: ['Empirical Benchmarks'],
        summary: 'Run 36-probe Adversarial Regression Suite live through src/llm/pipeline.ts (tracks previously discovered failure modes; see /api/benchmark/blind for unseen generalization)',
        responses: { '200': { description: 'GeneralizationSuiteReport with precision, recall, F1, FPR and family breakdown' } },
      },
    },
    '/api/redteam': {
      get: {
        tags: ['Empirical Benchmarks'],
        summary: 'Run 68-vector Adversarial Red-Team Gate Fuzzer with dynamic L0-L3 gate-subset ablation, curated public advisory split, V10 stress suite, and Blind Auto-Generated Eval summary',
        responses: { '200': { description: 'RedTeamFuzzerReport, dynamic L0-L3 ablation, ExternalAdvisoryEvalReport, V10BenchmarkReport, and BlindEvalReport' } },
      },
    },
    '/api/external-eval': {
      get: {
        tags: ['Empirical Benchmarks'],
        summary: 'Evaluate verifier dynamically across 36 curated public advisory claims (18 dev + 18 curated public advisory split)',
        responses: { '200': { description: 'ExternalAdvisoryEvalReport with Wilson 95% CIs' } },
      },
    },
    '/api/sensitivity': {
      post: {
        tags: ['Simulation & Optimization'],
        summary: 'Run Tornado one-way sensitivity analysis perturbing SL5 control log-odds priors (±50%) and OC edge priors (±25%)',
        responses: { '200': { description: 'TornadoSensitivityReport' } },
      },
    },
    '/monograph': {
      get: {
        tags: ['Empirical Benchmarks'],
        summary: 'Serve standalone zero-dependency printable Swiss Intelligence Monograph HTML (also available at /api/monograph)',
        responses: { '200': { description: 'Printable HTML research monograph with inline vector SVG figures' } },
      },
    },
    '/api/benchmark/live': {
      post: {
        tags: ['Empirical Benchmarks'],
        summary: 'Run Level-4 live BYOK multi-LLM evaluation (OpenRouter, OpenAI, Anthropic, Gemini)',
        responses: { '200': { description: 'Augmented BenchmarkReport with live LLM metrics' } },
      },
    },
  },
} as const;

export function registerOpenApiRoute(app: Hono): void {
  app.get('/api/openapi.json', (c) => c.json(OPENAPI_31_SPEC));
}
