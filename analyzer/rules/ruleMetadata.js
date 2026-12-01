const { readContractJson } = require('../contracts/sharedContract');

const RULE_IDS = Object.freeze({
  SQL_INJECTION: 'SQL_INJECTION',
  COMMAND_INJECTION: 'COMMAND_INJECTION',
  CODE_EXECUTION: 'CODE_EXECUTION',
  OPEN_REDIRECT: 'OPEN_REDIRECT',
  PATH_TRAVERSAL: 'PATH_TRAVERSAL',
  SSRF: 'SSRF',
  XSS: 'XSS',
  NOSQL_INJECTION: 'NOSQL_INJECTION'
});

const IMPLEMENTED_RULE_IDS = Object.freeze(Object.values(RULE_IDS));
const LOCAL_SEVERITIES = Object.freeze({
  [RULE_IDS.OPEN_REDIRECT]: 'MEDIUM',
  [RULE_IDS.PATH_TRAVERSAL]: 'HIGH',
  [RULE_IDS.SSRF]: 'HIGH',
  [RULE_IDS.XSS]: 'MEDIUM',
  [RULE_IDS.NOSQL_INJECTION]: 'HIGH'
});
const VALID_SEVERITIES = new Set(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
let registry;

function getRegisteredRuleMetadata(type, entries = (registry ??= readContractJson('rule-registry.json'))) {
  const matches = entries.filter((rule) => rule.type === type);
  if (matches.length === 0) {
    return null;
  }
  const [entry] = matches;
  if (matches.length !== 1 || !['TAINT', 'PATTERN', 'CONFIGURATION', 'ADVANCED'].includes(entry.detectionMethod) ||
      !Array.isArray(entry.cweIds) ||
      entry.cweIds.length === 0 || entry.cweIds.some((id) => !/^CWE-\d+$/.test(id)) ||
      (Object.hasOwn(entry, 'severity') && !VALID_SEVERITIES.has(entry.severity))) {
    throw new Error(`Invalid shared rule registry entry for ${type}`);
  }

  const localSeverity = Object.hasOwn(LOCAL_SEVERITIES, type) ? LOCAL_SEVERITIES[type] : undefined;
  return {
    ...(localSeverity ? { severity: localSeverity } : {}),
    ...entry,
    cweIds: [...entry.cweIds]
  };
}

function getImplementedRuleMetadata(type) {
  if (!IMPLEMENTED_RULE_IDS.includes(type)) {
    return null;
  }
  const entry = getRegisteredRuleMetadata(type);
  if (entry?.detectionMethod !== 'TAINT') {
    throw new Error(`Expected one taint entry for ${type} in the shared rule registry`);
  }
  return entry;
}

module.exports = { RULE_IDS, IMPLEMENTED_RULE_IDS, getImplementedRuleMetadata, getRegisteredRuleMetadata };
