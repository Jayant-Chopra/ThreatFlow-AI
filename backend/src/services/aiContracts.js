const fs = require('node:fs');
const path = require('node:path');
const Ajv2020 = require('ajv/dist/2020').default;

const contractRoot = path.resolve(__dirname, '../../../contracts/threatflow-contracts/schemas');
const ajv = new Ajv2020({ allErrors: true, strict: true });
const inputSchema = JSON.parse(fs.readFileSync(path.join(contractRoot, 'ai-input.schema.json'), 'utf8'));
const outputSchema = JSON.parse(fs.readFileSync(path.join(contractRoot, 'ai-output.schema.json'), 'utf8'));
const validateInputShape = ajv.compile(inputSchema);
const validateOutputShape = ajv.compile(outputSchema);

function assertSchema(validate, value, label) {
  if (!validate(value)) {
    const detail = validate.errors.map(({ instancePath, message }) => `${instancePath || '/'} ${message}`).join('; ');
    throw new Error(`${label} does not match the shared contract: ${detail}`);
  }
}

function buildAiInput(scanId, analyzer, graph, evidenceByFinding = {}) {
  const paths = Array.isArray(graph?.attackPaths) ? graph.attackPaths : [];
  const input = {
    schemaVersion: '1.0',
    scanId,
    coverage: analyzer.coverage,
    riskSummary: graph.riskSummary,
    findings: analyzer.findings.map((finding) => ({
      finding,
      attackPaths: paths.filter((attackPath) => attackPath.findingId === finding.id),
      codeEvidence: Array.isArray(evidenceByFinding[finding.id]) ? evidenceByFinding[finding.id] : [],
    })),
  };
  assertSchema(validateInputShape, input, 'AI input');
  return input;
}

function validateAiOutput(output, input) {
  assertSchema(validateOutputShape, output, 'AI output');
  if (output.scanId !== input.scanId) throw new Error('AI output scanId does not match the requested scan.');
  if (output.status !== 'COMPLETED') throw new Error('AI provider output must have COMPLETED status.');

  const evidenceByFinding = new Map(input.findings.map(({ finding, attackPaths, codeEvidence }) => [
    finding.id,
    {
      evidenceIds: new Set(codeEvidence.map(({ id }) => id)),
      pathIds: new Set(attackPaths.map(({ id }) => id)),
    },
  ]));
  for (const insight of output.insights) {
    const validRefs = evidenceByFinding.get(insight.findingId);
    if (!validRefs) throw new Error(`AI output references unknown finding: ${insight.findingId}`);
    if (insight.evidenceIds.some((id) => !validRefs.evidenceIds.has(id))) {
      throw new Error(`AI output references unsupported evidence for finding ${insight.findingId}.`);
    }
    if (insight.pathIds.some((id) => !validRefs.pathIds.has(id))) {
      throw new Error(`AI output references unsupported attack path for finding ${insight.findingId}.`);
    }
  }

  const findingIds = new Set(input.findings.map(({ finding }) => finding.id));
  if (output.report.prioritizedFindingIds.some((id) => !findingIds.has(id))) {
    throw new Error('AI report prioritizes a finding that is not present in the scan.');
  }
  if (output.insights.length !== input.findings.length || input.findings.some(({ finding }) =>
    !output.insights.some((insight) => insight.findingId === finding.id))) {
    throw new Error('AI output must include exactly one insight per scan finding.');
  }
  return output;
}

module.exports = { buildAiInput, validateAiOutput };
