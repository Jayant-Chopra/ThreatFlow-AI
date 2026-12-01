const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { type: id, detectionMethod } = getImplementedRuleMetadata(RULE_IDS.ERROR_INFORMATION_EXPOSURE);

function run({ errorExposureSites }) {
  return errorExposureSites.map((site) => ({
    ...site,
    title: 'Potential Information Exposure Through Errors',
    confidence: 'MEDIUM'
  }));
}

const errorInformationExposureRule = { id, detectionMethod, run };

module.exports = { errorInformationExposureRule };
