const path = require('node:path');

const { scanProject } = require('./scanner');
const { parseDiscoveredFiles } = require('./parser');
const { buildProgramModel } = require('./model/programModel');
const { analyzeTaint } = require('./taint/taintAnalyzer');
const { buildInternalFindings } = require('./output/findingBuilder');
const { sqlInjectionRule } = require('./rules/sqlInjection');
const { commandInjectionRule } = require('./rules/commandInjection');
const { codeExecutionRule } = require('./rules/codeExecution');
const { openRedirectRule } = require('./rules/openRedirect');
const { pathTraversalRule } = require('./rules/pathTraversal');
const { ssrfRule } = require('./rules/ssrf');
const { xssRule } = require('./rules/xss');
const { nosqlInjectionRule } = require('./rules/nosqlInjection');
const { createRuleRegistry } = require('./rules/ruleRegistry');

const ruleRegistry = createRuleRegistry([
  sqlInjectionRule, commandInjectionRule, codeExecutionRule, openRedirectRule, pathTraversalRule, ssrfRule, xssRule,
  nosqlInjectionRule
]);

function buildProjectIdentity(scanResult) {
  return {
    name: path.basename(scanResult.projectPath) || scanResult.projectPath.replace(/[\\/]+$/, '') || '/',
    path: scanResult.projectPath
  };
}

function collectFindingCandidates(programModel, taintResult, parsedFiles = null) {
  if (!programModel) {
    return [];
  }
  return ruleRegistry.execute({ programModel, parsedFiles, taintResult: taintResult ?? analyzeTaint(programModel) });
}

function analyzeProjectWithDiagnostics(projectPath, workingDirectory = process.cwd()) {
  const scanResult = scanProject(projectPath, workingDirectory);
  const parsedFiles = parseDiscoveredFiles(scanResult);
  const programModel = buildProgramModel(parsedFiles, buildProjectIdentity(scanResult));
  const taintResult = analyzeTaint(programModel);
  programModel.diagnostics.push(...(taintResult.diagnostics ?? []));
  programModel.findings = ruleRegistry.execute({ programModel, parsedFiles, taintResult }, undefined, {
    diagnostics: programModel.diagnostics,
    buildBatch: (candidates, startIndex) => buildInternalFindings(programModel, candidates, startIndex, {
      requireVerifiedFlow: true
    })
  });

  return {
    output: programModel.toOutput(ruleRegistry.listRules().map(({ id }) => id)),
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
