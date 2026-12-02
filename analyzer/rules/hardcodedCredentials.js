const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { type: id, detectionMethod } = getImplementedRuleMetadata(RULE_IDS.HARDCODED_CREDENTIALS);

function run({ credentialSites }) {
  return credentialSites.map((site) => ({
    ...site,
    title: 'Potential Hardcoded Credential',
    confidence: 'MEDIUM'
  }));
}

const hardcodedCredentialsRule = { id, detectionMethod, run };

module.exports = { hardcodedCredentialsRule };
