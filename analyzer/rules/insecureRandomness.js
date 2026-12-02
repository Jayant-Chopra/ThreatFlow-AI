const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { type: id, detectionMethod } = getImplementedRuleMetadata(RULE_IDS.INSECURE_RANDOMNESS);

function run({ randomnessSites }) {
  return randomnessSites.map((site) => ({
    ...site,
    title: 'Potential Insecure Randomness',
    confidence: 'MEDIUM'
  }));
}

const insecureRandomnessRule = { id, detectionMethod, run };

module.exports = { insecureRandomnessRule };
