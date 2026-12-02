const { getVerifiedVulnerabilityContext } = require('./vulnerabilityContext');

const PURPOSES = new Set(['explanation', 'remediation', 'attack-path', 'report']);
const LIMITS = {
  maxFindings: [8, 64], maxEvidenceItems: [24, 128], maxItemBytes: [768, 2048],
  maxEvidenceBytes: [16 * 1024, 32 * 1024], maxContextBytes: [128 * 1024, 512 * 1024],
  maxCandidates: [128, 512], maxSupplementaryPerFinding: [4, 6]
};
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const bytes = (value) => Buffer.byteLength(JSON.stringify(value));

function validateOptions(value, fields) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.getPrototypeOf(value) !== Object.prototype || Object.keys(value).some((key) => !fields.includes(key))) {
    throw new TypeError('Invalid evidence selection options.');
  }
}

function readIds(value, max, label) {
  if (value === undefined) return null;
  if (!Array.isArray(value) || value.length > max || [...value].some((id) => typeof id !== 'string' || !id || id.length > 128)) {
    throw new TypeError(`Invalid ${label} selection.`);
  }
  return new Set(value);
}

function readLimits(value = {}) {
  validateOptions(value, Object.keys(LIMITS));
  return Object.fromEntries(Object.entries(LIMITS).map(([key, [fallback, max]]) => {
    const limit = Object.hasOwn(value, key) ? value[key] : fallback;
    if (!Number.isSafeInteger(limit) || limit < 0 || limit > max) throw new RangeError(`Invalid evidence limit ${key}.`);
    return [key, limit];
  }));
}

function prioritizedIds(row, purpose) {
  const { primary, steps } = row.evidenceSupport;
  const endpoints = steps.filter(({ role }) => role === 'source' || role === 'sink');
  const intermediate = steps.filter(({ role }) => role === 'variable');
  const sequence = purpose === 'attack-path' ? [endpoints[0]?.evidence, primary, endpoints[1]?.evidence, ...intermediate.map((step) => step.evidence)]
    : purpose === 'remediation' ? [primary, ...intermediate.map((step) => step.evidence), ...endpoints.map((step) => step.evidence)]
      : [primary, ...endpoints.map((step) => step.evidence), ...intermediate.map((step) => step.evidence)];
  return [...new Set([...sequence.map((entry) => entry?.evidenceId), ...row.facts.codeEvidence.map(({ id }) => id)].filter(Boolean))];
}

function projectRow(row, purpose, selected, allowed) {
  const { codeEvidence, primaryEvidenceId, ...facts } = row.facts;
  const support = row.evidenceSupport;
  const selectLink = (link) => {
    if (!link.evidenceId || selected.has(link.evidenceId)) return link;
    return { status: allowed && !allowed.has(link.evidenceId) ? 'not-selected' : 'omitted-budget', evidenceId: null };
  };
  const primary = selectLink(support.primary);
  const steps = support.steps.map((step) => ({ ...step, evidence: selectLink(step.evidence) }));
  return {
    facts, ruleKnowledge: row.ruleKnowledge,
    ...(purpose === 'remediation' ? { remediationKnowledge: row.remediationKnowledge } : {}),
    uncertainty: { ...row.uncertainty, optionalEvidenceMissing: primary.status !== 'available' ||
      steps.some(({ evidence }) => evidence.status !== 'available') },
    evidenceSupport: { ...support, primary, steps }, evidenceIds: [...selected]
  };
}

function selectEvidenceContext(scan, request, originatingOutput = scan?.output) {
  validateOptions(request, ['purpose', 'findingIds', 'evidenceIds', 'limits']);
  const { purpose } = request;
  if (!PURPOSES.has(purpose)) throw new TypeError('Unsupported internal evidence purpose.');
  const limits = readLimits(request.limits);
  const requested = readIds(request.findingIds, 512, 'finding ID');
  const allowed = readIds(request.evidenceIds, 256, 'evidence ID');
  const context = getVerifiedVulnerabilityContext(scan, originatingOutput);
  if (context.findings.length && purpose !== 'report' && !requested?.size) {
    throw new TypeError('Detailed evidence selection requires finding IDs.');
  }

  const buckets = Object.fromEntries(SEVERITIES.map((severity) => [severity, []]));
  const severityCounts = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0]));
  const matches = [];
  const eligibleEvidence = new Set();
  let matchCount = 0;
  for (const row of context.findings) {
    const { finding, codeEvidence } = row.facts;
    severityCounts[finding.severity]++;
    if (requested && !requested.has(finding.id)) continue;
    matchCount++;
    if (allowed) for (const { id } of codeEvidence) eligibleEvidence.add(id);
    const destination = purpose === 'report' ? buckets[finding.severity] : matches;
    if (destination.length < limits.maxFindings) destination.push(row);
  }
  const candidates = purpose === 'report' ? SEVERITIES.flatMap((severity) => buckets[severity]) : matches;
  if (requested && matchCount !== requested.size) throw new Error('Unknown finding ID in evidence selection.');
  if (allowed && [...allowed].some((id) => !eligibleEvidence.has(id))) throw new Error('Unknown or unassociated evidence ID.');

  const result = {
    status: 'bounded', purpose, coverage: context.coverage, diagnostics: context.diagnostics,
    diagnosticKinds: context.diagnosticKinds, limitations: context.limitations, summary: scan.output.summary, severityCounts,
    omittedFindingCount: matchCount, findings: [], evidence: []
  };
  let size = bytes(result);
  if (size > limits.maxContextBytes) return { status: 'unavailable', reason: 'mandatory-context-exceeds-budget' };

  const selectedRows = [];
  for (const row of candidates.slice(0, limits.maxFindings)) {
    const ids = new Set();
    const projected = projectRow(row, purpose, ids, allowed);
    const delta = bytes(projected) + (result.findings.length ? 1 : 0);
    if (size + delta > limits.maxContextBytes) break;
    size += delta;
    result.findings.push(projected);
    const ordered = prioritizedIds(row, purpose).filter((id) => !allowed || allowed.has(id));
    selectedRows.push({ row, ids, ordered, items: new Map(row.facts.codeEvidence.map((item) => [item.id, item])) });
  }
  result.omittedFindingCount -= selectedRows.length;

  const pool = new Set();
  let evidenceSize = 2; // JSON array brackets
  let attempts = 0;
  let omittedEvidence = false;
  // First choice for every finding precedes supplementary choices for any finding.
  for (let priority = 0; priority <= limits.maxSupplementaryPerFinding; priority++) {
    for (const [index, entry] of selectedRows.entries()) {
      const id = entry.ordered[priority];
      if (!id) continue;
      if (attempts >= limits.maxCandidates) { omittedEvidence = true; continue; }
      attempts++;
      const item = entry.items.get(id);
      const itemSize = bytes(item);
      const extra = pool.has(id) ? 0 : itemSize + (pool.size ? 1 : 0);
      if (itemSize > limits.maxItemBytes || (extra && pool.size >= limits.maxEvidenceItems) ||
          evidenceSize + extra > limits.maxEvidenceBytes) { omittedEvidence = true; continue; }
      entry.ids.add(id);
      const projected = projectRow(entry.row, purpose, entry.ids, allowed);
      const delta = extra + bytes(projected) - bytes(result.findings[index]);
      if (size + delta > limits.maxContextBytes) { entry.ids.delete(id); omittedEvidence = true; continue; }
      size += delta;
      evidenceSize += extra;
      result.findings[index] = projected;
      if (!pool.has(id)) { pool.add(id); result.evidence.push(item); }
    }
  }
  if (selectedRows.some(({ ids, ordered }) => ids.size < ordered.length)) omittedEvidence = true;
  if (!omittedEvidence && result.omittedFindingCount === 0) result.status = 'ready';
  return structuredClone(result);
}

module.exports = { selectEvidenceContext };
