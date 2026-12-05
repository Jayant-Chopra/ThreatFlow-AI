const { readContractJson } = require('../contracts/sharedContract');

const RULE_IDS = Object.freeze({
  SQL_INJECTION: 'SQL_INJECTION',
  COMMAND_INJECTION: 'COMMAND_INJECTION',
  CODE_EXECUTION: 'CODE_EXECUTION',
  OPEN_REDIRECT: 'OPEN_REDIRECT',
  PATH_TRAVERSAL: 'PATH_TRAVERSAL',
  SSRF: 'SSRF',
  XSS: 'XSS',
  NOSQL_INJECTION: 'NOSQL_INJECTION',
  HARDCODED_CREDENTIALS: 'HARDCODED_CREDENTIALS',
  WEAK_CRYPTOGRAPHY: 'WEAK_CRYPTOGRAPHY',
  INSECURE_COOKIE_CONFIGURATION: 'INSECURE_COOKIE_CONFIGURATION',
  INSECURE_JWT_VERIFICATION: 'INSECURE_JWT_VERIFICATION',
  ERROR_INFORMATION_EXPOSURE: 'ERROR_INFORMATION_EXPOSURE',
  INSECURE_RANDOMNESS: 'INSECURE_RANDOMNESS',
  DISABLED_TLS_VERIFICATION: 'DISABLED_TLS_VERIFICATION',
  PROTOTYPE_POLLUTION: 'PROTOTYPE_POLLUTION',
  REDOS: 'REDOS',
  MASS_ASSIGNMENT: 'MASS_ASSIGNMENT',
  UNSAFE_DESERIALIZATION: 'UNSAFE_DESERIALIZATION',
  UNRESTRICTED_FILE_UPLOAD: 'UNRESTRICTED_FILE_UPLOAD'
});

const IMPLEMENTED_RULE_IDS = Object.freeze(Object.values(RULE_IDS));
const LOCAL_SEVERITIES = Object.freeze({
  [RULE_IDS.OPEN_REDIRECT]: 'MEDIUM',
  [RULE_IDS.PATH_TRAVERSAL]: 'HIGH',
  [RULE_IDS.SSRF]: 'HIGH',
  [RULE_IDS.XSS]: 'MEDIUM',
  [RULE_IDS.NOSQL_INJECTION]: 'HIGH',
  [RULE_IDS.HARDCODED_CREDENTIALS]: 'HIGH',
  [RULE_IDS.WEAK_CRYPTOGRAPHY]: 'MEDIUM',
  [RULE_IDS.INSECURE_COOKIE_CONFIGURATION]: 'MEDIUM',
  [RULE_IDS.INSECURE_JWT_VERIFICATION]: 'HIGH',
  [RULE_IDS.ERROR_INFORMATION_EXPOSURE]: 'MEDIUM',
  [RULE_IDS.INSECURE_RANDOMNESS]: 'MEDIUM',
  [RULE_IDS.DISABLED_TLS_VERIFICATION]: 'HIGH',
  [RULE_IDS.PROTOTYPE_POLLUTION]: 'HIGH',
  [RULE_IDS.REDOS]: 'MEDIUM',
  [RULE_IDS.MASS_ASSIGNMENT]: 'HIGH',
  [RULE_IDS.UNSAFE_DESERIALIZATION]: 'HIGH',
  [RULE_IDS.UNRESTRICTED_FILE_UPLOAD]: 'HIGH'
});
let registry;
let validSeverities;

function getRegisteredRuleMetadata(type, entries = (registry ??= readContractJson('rule-registry.json'))) {
  const matches = entries.filter((rule) => rule.type === type);
  if (matches.length === 0) {
    return null;
  }
  const [entry] = matches;
  validSeverities ??= new Set(readContractJson('schemas/analyzer.schema.json').properties.findings.items.properties.severity.enum);
  const localSeverity = Object.hasOwn(LOCAL_SEVERITIES, type) ? LOCAL_SEVERITIES[type] : undefined;
  if (matches.length !== 1 || !['TAINT', 'PATTERN', 'CONFIGURATION', 'ADVANCED'].includes(entry.detectionMethod) ||
      !Array.isArray(entry.cweIds) ||
      entry.cweIds.length === 0 || entry.cweIds.some((id) => !/^CWE-\d+$/.test(id)) ||
      (Object.hasOwn(entry, 'severity') && !validSeverities.has(entry.severity)) ||
      (localSeverity !== undefined && !validSeverities.has(localSeverity))) {
    throw new Error(`Invalid shared rule registry entry for ${type}`);
  }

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
  if (!entry) {
    throw new Error(`Expected one entry for ${type} in the shared rule registry`);
  }
  return entry;
}

module.exports = { RULE_IDS, IMPLEMENTED_RULE_IDS, getImplementedRuleMetadata, getRegisteredRuleMetadata };
