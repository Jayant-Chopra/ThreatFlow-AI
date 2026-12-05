const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { type: id, detectionMethod } = getImplementedRuleMetadata(RULE_IDS.INSECURE_JWT_VERIFICATION);

function run({ jwtVerificationSites }) {
  return jwtVerificationSites.map((site) => ({
    ...site,
    title: 'Potential Insecure JWT Verification',
    confidence: 'MEDIUM'
  }));
}

const insecureJwtVerificationRule = { id, detectionMethod, run };

module.exports = { insecureJwtVerificationRule };
