const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { type: id, detectionMethod } = getImplementedRuleMetadata(RULE_IDS.INSECURE_COOKIE_CONFIGURATION);

function run({ cookieConfigurationSites }) {
  return cookieConfigurationSites.map((site) => ({
    ...site,
    title: 'Potential Insecure Cookie Configuration',
    confidence: 'MEDIUM'
  }));
}

const insecureCookieConfigurationRule = { id, detectionMethod, run };

module.exports = { insecureCookieConfigurationRule };
