const { getRegisteredRuleMetadata } = require('./ruleMetadata');
const { InvalidFindingCandidateError } = require('./ruleErrors');

const analysisInputs = {
  parsedFiles: Array.isArray,
  taintResult: (value) => Array.isArray(value?.sinks)
};

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function normalizeRuleDefinition(definition) {
  if (!isRecord(definition)) {
    throw new TypeError('Rule definition must be an object.');
  }

  const { id, detectionMethod, requires = [], run } = definition;
  if (typeof id !== 'string' || !id.trim()) {
    throw new TypeError('Rule definition requires a nonempty id.');
  }
  const entry = getRegisteredRuleMetadata(id);
  if (!entry) {
    throw new Error(`Unknown shared rule ID: ${id}`);
  }
  if (detectionMethod !== entry.detectionMethod) {
    throw new Error(`Rule ${id} detectionMethod must match the registry (${entry.detectionMethod}).`);
  }
  if (typeof run !== 'function') {
    throw new TypeError(`Rule ${id} requires a run function.`);
  }
  if (!Array.isArray(requires)) {
    throw new TypeError(`Rule ${id} requires must be an array of analysis inputs.`);
  }
  const requirements = [...requires];
  if (requirements.some((input) => typeof input !== 'string' || !Object.hasOwn(analysisInputs, input)) ||
      new Set(requirements).size !== requirements.length) {
    throw new Error(`Rule ${id} requires unique, supported analysis inputs.`);
  }
  if (detectionMethod === 'TAINT' && !requirements.includes('taintResult')) {
    throw new Error(`Rule ${id} must declare taintResult.`);
  }

  const metadata = Object.freeze({ ...entry, cweIds: Object.freeze(entry.cweIds) });
  return Object.freeze({
    id,
    detectionMethod,
    metadata,
    requires: Object.freeze(requirements),
    run(context) {
      if (!isRecord(context?.programModel)) {
        throw new TypeError(`Rule ${id} requires a Program Model.`);
      }
      for (const input of requirements) {
        if (!analysisInputs[input](context[input])) {
          throw new TypeError(`Rule ${id} requires valid ${input}.`);
        }
      }
      const candidates = run(context);
      if (!Array.isArray(candidates)) {
        throw new InvalidFindingCandidateError(`Rule ${id} must return an array of finding candidates.`);
      }
      return Array.from(candidates, (candidate) => {
        if (!isRecord(candidate) || typeof candidate.evidence !== 'string' || !candidate.evidence.trim()) {
          throw new InvalidFindingCandidateError(`Rule ${id} must return candidate objects with nonempty evidence.`, candidate?.file);
        }
        if ((candidate.type !== undefined && candidate.type !== id) ||
            (candidate.detectionMethod !== undefined && candidate.detectionMethod !== detectionMethod)) {
          throw new InvalidFindingCandidateError(`Rule ${id} returned a candidate for a different rule or strategy.`, candidate.file);
        }
        return { ...candidate, type: id, detectionMethod };
      });
    }
  });
}

function defineRules(definitions) {
  if (!Array.isArray(definitions)) {
    throw new TypeError('Rule definitions must be an array.');
  }
  const ids = new Set();
  const rules = Array.from(definitions, (definition) => {
    const rule = normalizeRuleDefinition(definition);
    if (ids.has(rule.id)) {
      throw new Error(`Duplicate rule ID: ${rule.id}`);
    }
    ids.add(rule.id);
    return rule;
  });
  return Object.freeze(rules);
}

module.exports = { defineRules };
