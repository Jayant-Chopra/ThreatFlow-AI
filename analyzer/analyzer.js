const path = require('node:path');

const { scanProject } = require('./scanner');
const { parseDiscoveredFiles } = require('./parser');
const { buildProgramModel, getProgramModelContext } = require('./model/programModel');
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
const { hardcodedCredentialsRule } = require('./rules/hardcodedCredentials');
const { weakCryptographyRule } = require('./rules/weakCryptography');
const { insecureCookieConfigurationRule } = require('./rules/insecureCookieConfiguration');
const { insecureJwtVerificationRule } = require('./rules/insecureJwtVerification');
const { errorInformationExposureRule } = require('./rules/errorInformationExposure');
const { insecureRandomnessRule } = require('./rules/insecureRandomness');
const { disabledTlsVerificationRule } = require('./rules/disabledTlsVerification');
const { prototypePollutionRule } = require('./rules/prototypePollution');
const { redosRule } = require('./rules/redos');
const { massAssignmentRule } = require('./rules/massAssignment');
const { unsafeDeserializationRule } = require('./rules/unsafeDeserialization');
const { unrestrictedFileUploadRule } = require('./rules/unrestrictedFileUpload');
const { createRuleRegistry } = require('./rules/ruleRegistry');
const { buildCodeEvidence } = require('./output/aiEvidence');
const { registerEvidenceReferences } = require('./contracts/validateEvidenceReferences');
const { buildVulnerabilityContext } = require('./output/vulnerabilityContext');
const { selectEvidenceContext } = require('./output/selectEvidenceContext');

const ruleRegistry = createRuleRegistry([
  sqlInjectionRule, commandInjectionRule, codeExecutionRule, openRedirectRule, pathTraversalRule, ssrfRule, xssRule,
  nosqlInjectionRule, hardcodedCredentialsRule, weakCryptographyRule, insecureCookieConfigurationRule, insecureJwtVerificationRule,
  errorInformationExposureRule, insecureRandomnessRule, disabledTlsVerificationRule, prototypePollutionRule, redosRule,
  massAssignmentRule, unsafeDeserializationRule, unrestrictedFileUploadRule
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
  const files = parsedFiles ?? getProgramModelContext(programModel)?.parsedFiles ?? [];
  return ruleRegistry.execute({ programModel, parsedFiles: files, taintResult: taintResult ?? analyzeTaint(programModel) });
}

function runScan(projectPath, workingDirectory, { captureEvidence = false, captureContext = false } = {}) {
  const scanResult = scanProject(projectPath, workingDirectory);
  const parsedFiles = captureEvidence ? parseDiscoveredFiles(scanResult, { captureEvidence }) : parseDiscoveredFiles(scanResult);
  const programModel = buildProgramModel(parsedFiles, buildProjectIdentity(scanResult));
  const taintResult = analyzeTaint(programModel);
  programModel.diagnostics.push(...(taintResult.diagnostics ?? []));
  programModel.findings = ruleRegistry.execute({ programModel, parsedFiles, taintResult }, undefined, {
    diagnostics: programModel.diagnostics,
    buildBatch: (candidates, startIndex) => buildInternalFindings(programModel, candidates, startIndex, {
      requireVerifiedFlow: true
    })
  });

  const output = programModel.toOutput(ruleRegistry.listRules().map(({ id }) => id));
  const parseErrors = parsedFiles.flatMap(({ error }, index) => error
    ? [{ file: output.files[index].path, error }] : []);
  if (!captureEvidence) return { output, parseErrors };
  const evidenceLinks = captureContext ? new Map() : undefined;
  const scan = registerEvidenceReferences({ output, parseErrors, ...buildCodeEvidence(programModel, output, parsedFiles, evidenceLinks) });
  if (captureContext) scan.vulnerabilityContext = buildVulnerabilityContext(scan, programModel, taintResult, evidenceLinks);
  return scan;
}

function analyzeProjectWithDiagnostics(projectPath, workingDirectory = process.cwd()) {
  return runScan(projectPath, workingDirectory);
}

function analyzeProjectWithEvidence(projectPath, workingDirectory = process.cwd()) {
  return runScan(projectPath, workingDirectory, { captureEvidence: true });
}

function analyzeProjectWithVulnerabilityContext(projectPath, workingDirectory = process.cwd()) {
  return runScan(projectPath, workingDirectory, { captureEvidence: true, captureContext: true });
}

function analyzeProject(projectPath, workingDirectory = process.cwd()) {
  return analyzeProjectWithDiagnostics(projectPath, workingDirectory).output;
}

module.exports = {
  analyzeProject,
  analyzeProjectWithDiagnostics,
  analyzeProjectWithEvidence,
  analyzeProjectWithVulnerabilityContext,
  selectEvidenceContext,
  collectFindingCandidates
};
