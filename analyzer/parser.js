const fs = require('node:fs');
const path = require('node:path');
const babelParser = require('@babel/parser');
const { VISITOR_KEYS } = require('@babel/types');
const MAX_SOURCE_BYTES = 2 * 1024 * 1024;
const MAX_AST_DEPTH = 256;
const MAX_AST_NODES = 100000;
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
  if (Buffer.byteLength(source) > MAX_SOURCE_BYTES) {
    return sourceLimitError(normalizedFile);
  }

  try {
    const ast = babelParser.parse(source, {
      ...PARSER_OPTIONS,
      sourceFilename: normalizedFile,
      ...(captureEvidence ? { tokens: true } : {})
    });
    const pending = [[ast, 0]];
    let nodes = 0;
    while (pending.length) {
      const [node, depth] = pending.pop();
      if (++nodes > MAX_AST_NODES || depth > MAX_AST_DEPTH) {
        return { file: normalizedFile, error: { type: 'PARSE_ERROR', message: 'JavaScript AST exceeds analysis limits.' } };
      }
      for (const key of VISITOR_KEYS[node.type] ?? []) {
        const child = node[key];
        if (Array.isArray(child)) {
          for (const entry of child) if (entry) pending.push([entry, depth + 1]);
        } else if (child) {
          pending.push([child, depth + 1]);
        }
      }
    }
    if (!captureEvidence) return { file: normalizedFile, source, ast };
    const evidenceTokens = ast.tokens.map(({ type, start, end }) => ({ label: type.label ?? type, start, end }));
    delete ast.tokens;
    return { file: normalizedFile, source, ast, evidenceTokens };
  } catch (error) {
    return buildParseError(normalizedFile, source, error);
  }
}

function sourceLimitError(file) {
  return { file, error: { type: 'READ_ERROR', message: 'JavaScript file exceeds the source limit or changed while reading.' } };
}

function parseFile(filePath, displayPath = filePath, evidenceBudget, root = evidenceBudget?.root) {
  const normalizedFile = normalizeFilePath(displayPath);
  let source;

  try {
    const target = fs.realpathSync(filePath);
    if (root) {
      const relative = path.relative(root, target);
      if (!relative || path.isAbsolute(relative) || relative === '..' || relative.startsWith(`..${path.sep}`) ||
          path.relative(filePath, target) !== '') {
        throw new Error('File does not resolve to the inventoried path.');
      }
    }
    const before = fs.statSync(target);
    if (!before.isFile()) throw new Error('Expected a regular file.');
    if (before.size > MAX_SOURCE_BYTES) return sourceLimitError(normalizedFile);
    const fd = fs.openSync(target, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0) | (fs.constants.O_NOFOLLOW ?? 0));
    try {
      const stats = fs.fstatSync(fd);
      if (!stats.isFile() || stats.dev !== before.dev || stats.ino !== before.ino ||
          fs.realpathSync(target) !== target) throw new Error('Source path changed while opening.');
      if (stats.size > MAX_SOURCE_BYTES) return sourceLimitError(normalizedFile);
      const buffer = Buffer.allocUnsafe(stats.size + 1);
      let length = 0;
      while (length < buffer.length) {
        const read = fs.readSync(fd, buffer, length, buffer.length - length, null);
        if (!read) break;
        length += read;
      }
      if (length !== stats.size) return sourceLimitError(normalizedFile);
      source = buffer.toString('utf8', 0, length);
    } finally {
      fs.closeSync(fd);
    }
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
  let root;
  try {
    root = scanResult.canonicalRoot ?? fs.realpathSync(scanResult.projectPath);
  } catch {
    throw new Error('Unable to resolve the project path for analysis.');
  }
  const budget = captureEvidence ? { remaining: MAX_EVIDENCE_SNAPSHOT_BYTES } : undefined;
  return scanResult.files.map((file) => {
    const absolutePath = path.resolve(root, file.path);
    return parseFile(absolutePath, file.path, budget, root);
  });
}

module.exports = {
  PARSER_OPTIONS,
  parseDiscoveredFiles,
  parseFile,
  parseSource
};
