const fs = require('node:fs');
const path = require('node:path');

const LEGACY_OUTPUT_SCHEMA_VERSION = '1.0';
const TARGET_OUTPUT_SCHEMA_VERSION = '2.0';
const CONTRACT_ROOT = path.resolve(__dirname, '../../contracts/threatflow-contracts');

function readContractJson(relativePath) {
  const file = path.join(CONTRACT_ROOT, relativePath);
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (error) {
    throw new Error(`Unable to load shared analyzer contract file ${file}`, { cause: error });
  }
}

module.exports = {
  LEGACY_OUTPUT_SCHEMA_VERSION,
  TARGET_OUTPUT_SCHEMA_VERSION,
  readContractJson
};
