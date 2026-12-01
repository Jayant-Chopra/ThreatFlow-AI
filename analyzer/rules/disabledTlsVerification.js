const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { type: id, detectionMethod } = getImplementedRuleMetadata(RULE_IDS.DISABLED_TLS_VERIFICATION);

function run({ tlsConfigurationSites }) {
  return tlsConfigurationSites.map((site) => ({
    ...site,
    title: 'Potential Disabled TLS Certificate Verification',
    confidence: 'HIGH'
  }));
}

const disabledTlsVerificationRule = { id, detectionMethod, run };

module.exports = { disabledTlsVerificationRule };
