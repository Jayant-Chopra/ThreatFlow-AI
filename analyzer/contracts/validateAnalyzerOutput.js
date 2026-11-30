const Ajv2020 = require('ajv/dist/2020').default;
const { TARGET_OUTPUT_SCHEMA_VERSION, readContractJson } = require('./sharedContract');
const { validateAnalyzerReferences } = require('./validateAnalyzerReferences');

let validate;

function validateAnalyzerOutput(output) {
  if (!validate) {
    const schema = readContractJson('schemas/analyzer.schema.json');
    if (schema.properties?.schemaVersion?.const !== TARGET_OUTPUT_SCHEMA_VERSION) {
      throw new Error(`Shared analyzer schema must declare version ${TARGET_OUTPUT_SCHEMA_VERSION}`);
    }
    validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  }

  if (validate(output)) {
    const errors = validateAnalyzerReferences(output);
    return { valid: errors.length === 0, errors };
  }
  const errors = (validate.errors ?? []).map(({ instancePath, schemaPath, keyword, message, params }) => ({
    instancePath,
    schemaPath,
    keyword,
    message,
    params
  }));
  return { valid: false, errors };
}

module.exports = { validateAnalyzerOutput };
