const { readContractJson } = require('../contracts/sharedContract');

const RULE_IDS = Object.freeze({
  SQL_INJECTION: 'SQL_INJECTION',
  COMMAND_INJECTION: 'COMMAND_INJECTION',
  CODE_EXECUTION: 'CODE_EXECUTION'
});

const IMPLEMENTED_RULE_IDS = Object.freeze(Object.values(RULE_IDS));
let registry;

function getRegisteredRuleMetadata(type) {
  registry ??= readContractJson('rule-registry.json');
  const matches = registry.filter((rule) => rule.type === type);
  if (matches.length === 0) {
    return null;
  }
  const [entry] = matches;
  if (matches.length !== 1 || !['TAINT', 'PATTERN', 'CONFIGURATION', 'ADVANCED'].includes(entry.detectionMethod) ||
      !Array.isArray(entry.cweIds) ||
      entry.cweIds.length === 0 || entry.cweIds.some((id) => !/^CWE-\d+$/.test(id))) {
    throw new Error(`Invalid shared rule registry entry for ${type}`);
  }

  return { ...entry, cweIds: [...entry.cweIds] };
}

function getImplementedRuleMetadata(type) {
  if (!IMPLEMENTED_RULE_IDS.includes(type)) {
    return null;
  }
  const entry = getRegisteredRuleMetadata(type);
  if (entry?.implementationStatus !== 'BASELINE' || entry.detectionMethod !== 'TAINT') {
    throw new Error(`Expected one baseline taint entry for ${type} in the shared rule registry`);
  }
  return entry;
}

module.exports = { RULE_IDS, IMPLEMENTED_RULE_IDS, getImplementedRuleMetadata, getRegisteredRuleMetadata };
