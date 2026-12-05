import crypto from 'node:crypto';

/**
 * Deterministic canonical JSON serialization (sorted keys recursively)
 * so SHA-256 digests are bit-exact across runs, machines, and JS runtimes.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const sortedKeys = Object.keys(obj).sort();
  const entries = sortedKeys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${entries.join(',')}}`;
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function hashCanonical(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}

export interface MerkleProofNode {
  sibling: string;
  position: 'left' | 'right';
}

export interface MerkleTreeResult {
  root: string;
  leaves: string[];
  proofs: MerkleProofNode[][];
}

/**
 * Builds a binary SHA-256 Merkle tree over an ordered list of leaf hex hashes.
 * Uses domain separation prefixes (0x00 for leaf, 0x01 for internal node)
 * to prevent second-preimage attacks.
 */
export function buildMerkleTree(rawLeaves: string[]): MerkleTreeResult {
  if (rawLeaves.length === 0) {
    const emptyRoot = sha256Hex('AEGIS_SL5_EMPTY_MERKLE_TREE');
    return { root: emptyRoot, leaves: [], proofs: [] };
  }

  const leaves = rawLeaves.map((h) => sha256Hex(`00:${h}`));
  const levels: string[][] = [leaves];

  let current = leaves;
  while (current.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      next.push(sha256Hex(`01:${left}:${right}`));
    }
    levels.push(next);
    current = next;
  }

  const proofs: MerkleProofNode[][] = leaves.map((_, leafIndex) => {
    const proof: MerkleProofNode[] = [];
    let idx = leafIndex;
    for (let lvl = 0; lvl < levels.length - 1; lvl++) {
      const nodes = levels[lvl];
      const isRight = idx % 2 === 1;
      const siblingIdx = isRight ? idx - 1 : Math.min(idx + 1, nodes.length - 1);
      proof.push({
        sibling: nodes[siblingIdx],
        position: isRight ? 'left' : 'right',
      });
      idx = Math.floor(idx / 2);
    }
    return proof;
  });

  return {
    root: levels[levels.length - 1][0],
    leaves,
    proofs,
  };
}

/**
 * Verifies a single leaf hash against a claimed Merkle root using its inclusion proof.
 */
export function verifyMerkleProof(
  rawLeafHash: string,
  proof: MerkleProofNode[],
  expectedRoot: string,
): boolean {
  let computed = sha256Hex(`00:${rawLeafHash}`);
  for (const step of proof) {
    if (step.position === 'left') {
      computed = sha256Hex(`01:${step.sibling}:${computed}`);
    } else {
      computed = sha256Hex(`01:${computed}:${step.sibling}`);
    }
  }
  return computed === expectedRoot;
}
