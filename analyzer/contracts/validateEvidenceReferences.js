const { createHash } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');

const provenance = new WeakMap();

function fingerprint(output) {
  return createHash('sha256').update(JSON.stringify(output)).digest('hex');
}

// Trusted caller only. The analyzer has already validated output and selected
// evidence solely from its own model and the in-memory parser snapshot.
function registerEvidenceReferences(result) {
  if (provenance.has(result)) throw new Error('Analyzer evidence references are already registered.');
  const { output, evidenceByFinding, primaryEvidenceIds } = result;
  provenance.set(result, {
    output,
    fingerprint: fingerprint(output),
    evidenceByFinding: structuredClone(evidenceByFinding),
    primaryEvidenceIds: { ...primaryEvidenceIds }
  });
  if (!validateEvidenceReferences(result).valid) throw new Error('Invalid analyzer evidence references.');
  return result;
}

function validateEvidenceReferences(result, originatingOutput = result?.output) {
  const expected = provenance.get(result);
  if (!expected || expected.output !== originatingOutput || result.output !== originatingOutput) {
    return { valid: false, errors: ['EVIDENCE_SNAPSHOT_MISMATCH'] };
  }
  let current;
  try {
    current = fingerprint(result.output);
  } catch {
    return { valid: false, errors: ['ANALYZER_REFERENCES_CHANGED'] };
  }
  if (current !== expected.fingerprint) {
    return { valid: false, errors: ['ANALYZER_REFERENCES_CHANGED'] };
  }

  const errors = new Set();
  const { evidenceByFinding, primaryEvidenceIds } = result;
  if (!evidenceByFinding || typeof evidenceByFinding !== 'object' || !primaryEvidenceIds || typeof primaryEvidenceIds !== 'object') {
    return { valid: false, errors: ['INVALID_EVIDENCE_ASSOCIATION'] };
  }
  const findings = new Set(result.output.findings.map(({ id }) => id));
  const canonical = new Map();
  for (const [id, items] of Object.entries(evidenceByFinding)) {
    if (!findings.has(id)) {
      errors.add('UNKNOWN_FINDING');
      continue;
    }
    if (!Array.isArray(items)) {
      errors.add('INVALID_EVIDENCE_ASSOCIATION');
      continue;
    }
    const local = new Set();
    for (const item of items) {
      if (typeof item?.id !== 'string') {
        errors.add('INVALID_EVIDENCE_ASSOCIATION');
        continue;
      }
      if (local.has(item.id)) errors.add('DUPLICATE_EVIDENCE_ID');
      local.add(item.id);
      if (canonical.has(item.id) && !isDeepStrictEqual(canonical.get(item.id), item)) {
        errors.add('CONFLICTING_EVIDENCE_ID');
      }
      canonical.set(item.id, item);
    }
    if (!isDeepStrictEqual(items, expected.evidenceByFinding[id])) errors.add('INVALID_EVIDENCE_ASSOCIATION');
  }
  for (const id of findings) {
    if (!Object.hasOwn(evidenceByFinding, id)) errors.add('MISSING_FINDING_EVIDENCE');
  }
  if (!isDeepStrictEqual(primaryEvidenceIds, expected.primaryEvidenceIds)) errors.add('INVALID_PRIMARY_EVIDENCE');
  return { valid: errors.size === 0, errors: [...errors] };
}

module.exports = { registerEvidenceReferences, validateEvidenceReferences };
