const fs = require('node:fs');
const path = require('node:path');
const babelParser = require('@babel/parser');
const MAX_EVIDENCE_FILE_BYTES = 256 * 1024;
const MAX_EVIDENCE_SNAPSHOT_BYTES = 1024 * 1024;

const PARSER_OPTIONS = Object.freeze({
  allowAwaitOutsideFunction: true,
  errorRecovery: false,
  plugins: ['dynamicImport', 'importMeta', 'topLevelAwait'],
  ranges: true,
  sourceType: 'unambiguous'
});

function normalizeFilePath(filePath) {
  return filePath.replace(/\\/g, '/');
}

function buildParseError(file, source, error) {
  const parseError = {
    type: 'PARSE_ERROR',
    message: error.loc
      ? `JavaScript parsing failed at line ${error.loc.line}, column ${error.loc.column + 1}.`
      : 'JavaScript parsing failed.'
  };

  if (error.loc) {
    parseError.line = error.loc.line;
    parseError.column = error.loc.column;
  }

  return { file, source, error: parseError };
}

function parseSource(file, source, { captureEvidence = false } = {}) {
  const normalizedFile = normalizeFilePath(file);

  try {
    const ast = babelParser.parse(source, {
      ...PARSER_OPTIONS,
      sourceFilename: normalizedFile,
      ...(captureEvidence ? { tokens: true } : {})
    });
    if (!captureEvidence) return { file: normalizedFile, source, ast };
    const evidenceTokens = ast.tokens.map(({ type, start, end }) => ({ label: type.label ?? type, start, end }));
    delete ast.tokens;
    return { file: normalizedFile, source, ast, evidenceTokens };
  } catch (error) {
    return buildParseError(normalizedFile, source, error);
  }
}

function parseFile(filePath, displayPath = filePath, evidenceBudget) {
  const normalizedFile = normalizeFilePath(displayPath);
  let source;

  try {
    let target = filePath;
    if (evidenceBudget) {
      target = fs.realpathSync(filePath);
      const relative = path.relative(evidenceBudget.root, target);
      if (!relative || path.isAbsolute(relative) || relative === '..' || relative.startsWith(`..${path.sep}`)) {
        throw new Error('File is outside the scan root.');
      }
    }
    source = fs.readFileSync(target, 'utf8');
  } catch {
    return {
      file: normalizedFile,
      error: {
        type: 'READ_ERROR',
        message: 'Unable to read the JavaScript file.'
      }
    };
  }

  const bytes = evidenceBudget && source.length <= MAX_EVIDENCE_FILE_BYTES ? Buffer.byteLength(source) : Infinity;
  const captureEvidence = Boolean(evidenceBudget && bytes <= MAX_EVIDENCE_FILE_BYTES && bytes <= evidenceBudget.remaining);
  if (captureEvidence) evidenceBudget.remaining -= bytes;
  return parseSource(normalizedFile, source, { captureEvidence });
}

function parseDiscoveredFiles(scanResult, { captureEvidence = false } = {}) {
  let budget;
  if (captureEvidence) {
    try {
      budget = { root: fs.realpathSync(scanResult.projectPath), remaining: MAX_EVIDENCE_SNAPSHOT_BYTES };
    } catch {
      throw new Error('Unable to resolve the project path for evidence.');
    }
  }
  return scanResult.files.map((file) => {
    const absolutePath = path.resolve(scanResult.projectPath, file.path);
    return parseFile(absolutePath, file.path, budget);
  });
}

module.exports = {
  PARSER_OPTIONS,
  parseDiscoveredFiles,
  parseFile,
  parseSource
};
