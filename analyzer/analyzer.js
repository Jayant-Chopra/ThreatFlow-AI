const path = require('node:path');

const { scanProject } = require('./scanner');
const { parseDiscoveredFiles } = require('./parser');
const { buildProgramModel } = require('./model/programModel');
const { analyzeTaint } = require('./taint/taintAnalyzer');
const { buildInternalFindings } = require('./output/findingBuilder');
const { collectSqlInjectionCandidates } = require('./rules/sqlInjection');
const { collectCommandInjectionCandidates } = require('./rules/commandInjection');
const { collectCodeExecutionCandidates } = require('./rules/codeExecution');
const { RULE_IDS } = require('./rules/ruleMetadata');

const activeRules = [
  [RULE_IDS.SQL_INJECTION, collectSqlInjectionCandidates],
  [RULE_IDS.COMMAND_INJECTION, collectCommandInjectionCandidates],
  [RULE_IDS.CODE_EXECUTION, collectCodeExecutionCandidates]
];

function buildProjectIdentity(scanResult) {
  return {
    name: path.basename(scanResult.projectPath) || scanResult.projectPath.replace(/[\\/]+$/, '') || '/',
    path: scanResult.projectPath
  };
}

function collectFindingCandidates(programModel, taintResult) {
  return activeRules.flatMap(([, collect]) => collect(programModel, taintResult));
}

function analyzeProjectWithDiagnostics(projectPath, workingDirectory = process.cwd()) {
  const scanResult = scanProject(projectPath, workingDirectory);
  const parsedFiles = parseDiscoveredFiles(scanResult);
  const programModel = buildProgramModel(parsedFiles, buildProjectIdentity(scanResult));
  const taintResult = analyzeTaint(programModel);
  programModel.findings = buildInternalFindings(
    programModel,
    collectFindingCandidates(programModel, taintResult)
  );

  return {
    output: programModel.toOutput(activeRules.map(([id]) => id)),
    parseErrors: parsedFiles
      .filter((parsedFile) => parsedFile.error)
      .map((parsedFile) => ({ file: parsedFile.file, error: parsedFile.error }))
  };
}

function analyzeProject(projectPath, workingDirectory = process.cwd()) {
  return analyzeProjectWithDiagnostics(projectPath, workingDirectory).output;
}

module.exports = {
  analyzeProject,
  analyzeProjectWithDiagnostics,
  collectFindingCandidates
};
