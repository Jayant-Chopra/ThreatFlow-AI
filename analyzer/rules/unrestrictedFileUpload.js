const { RULE_IDS, getImplementedRuleMetadata } = require('./ruleMetadata');

const { type: id, detectionMethod } = getImplementedRuleMetadata(RULE_IDS.UNRESTRICTED_FILE_UPLOAD);

function run({ uploadConfigurationSites }) {
  return uploadConfigurationSites.map((site) => ({
    ...site,
    confidence: 'MEDIUM',
    title: 'Potential Unrestricted File Upload'
  }));
}

const unrestrictedFileUploadRule = { id, detectionMethod, run };

module.exports = { unrestrictedFileUploadRule };
