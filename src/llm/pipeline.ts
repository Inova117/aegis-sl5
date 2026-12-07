import crypto from 'node:crypto';
import type { AnalyzeRequest, AtomicClaimInput, ThreatDossier } from '../shared/types.js';
import { verifyAtomicClaimsWithLocalNli } from '../verifier/claimVerifier.js';
import { synthesizeClaimsDeterministic } from './deterministicSynthesizer.js';
import { buildGroundedLlmPrompt, callByokLlm } from './providers.js';
import { AtomicClaimSchema } from './schemas.js';

export { AtomicClaimSchema, synthesizeClaimsDeterministic };

export async function runThreatIntelligencePipeline(req: AnalyzeRequest): Promise<ThreatDossier> {
  const started = performance.now();
  let candidateClaims: AtomicClaimInput[] = [];
  let mode: ThreatDossier['mode'] = 'DETERMINISTIC_NEURO_SYMBOLIC';
  let modelUsed = 'AEGIS-BM25-GraphSolver-v1 (Deterministic Zero-Key)';

  if (req.customClaims && req.customClaims.length > 0) {
    candidateClaims = req.customClaims;
    modelUsed = 'Direct Claim Audit Input (6-Gate Verifier)';
  } else if (req.provider !== 'deterministic') {
    const envKey =
      req.provider === 'openai'
        ? process.env.OPENAI_API_KEY
        : req.provider === 'anthropic'
          ? process.env.ANTHROPIC_API_KEY
          : req.provider === 'openrouter'
            ? process.env.OPENROUTER_API_KEY
            : process.env.GEMINI_API_KEY;
    const effectiveKey = (req.apiKey ?? envKey ?? '').trim();

    if (!effectiveKey) {
      throw new Error(
        `BYOK provider '${req.provider}' selected, but no API key was supplied via runtime BYOK input or environment variable.`,
      );
    }

    const defaultModel =
      req.provider === 'openai'
        ? process.env.OPENAI_MODEL || 'gpt-6.2'
        : req.provider === 'anthropic'
          ? process.env.ANTHROPIC_MODEL || 'claude-sonnet-5-5'
          : req.provider === 'openrouter'
            ? process.env.OPENROUTER_MODEL || 'anthropic/claude-opus-5-5'
            : process.env.GEMINI_MODEL || 'gemini-4';
    const chosenModel = req.model?.trim() || defaultModel;

    const prompt = buildGroundedLlmPrompt(req.rawText, req.architectureId, req.ocTier);
    candidateClaims = await callByokLlm(req.provider, effectiveKey, chosenModel, prompt);

    mode =
      req.provider === 'openai'
        ? 'BYOK_OPENAI'
        : req.provider === 'anthropic'
          ? 'BYOK_ANTHROPIC'
          : req.provider === 'openrouter'
            ? 'BYOK_OPENROUTER'
            : 'BYOK_GEMINI';
    modelUsed = chosenModel;
  } else {
    candidateClaims = synthesizeClaimsDeterministic(req.rawText, req.architectureId, req.ocTier);
  }

  const verified = await verifyAtomicClaimsWithLocalNli(candidateClaims, req.architectureId, req.ocTier, {
    g1Mode: 'hybrid_nli',
  });

  return {
    dossierId: `AEGIS-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
    createdAt: new Date().toISOString(),
    architectureId: req.architectureId,
    ocTier: req.ocTier,
    mode,
    modelUsed,
    inputTitle: req.title?.trim() || 'Frontier AI Datacenter Threat Assessment',
    inputExcerpt: req.rawText.trim().slice(0, 420),
    corpusMerkleRoot: verified.corpusMerkleRoot,
    dossierMerkleRoot: verified.dossierMerkleRoot,
    summary: verified.summary,
    claims: verified.verifiedClaims,
    computeMs: Number((performance.now() - started).toFixed(2)),
  };
}
