const fs = require('node:fs');
const path = require('node:path');

const IGNORED_DIRECTORY_NAMES = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'coverage',
  'generated',
  'vendor'
]);

function normalizePath(filePath) {
  return filePath.replace(/\\/g, '/');
}

class ProjectPathError extends Error {}

function validateProjectPath(projectPath, workingDirectory = process.cwd()) {
  if (!projectPath) {
    return { valid: false, message: 'A project path is required.' };
  }
  if (typeof projectPath !== 'string' || typeof workingDirectory !== 'string') {
    return { valid: false, message: 'Project paths must be strings.' };
  }

  const resolvedPath = path.resolve(workingDirectory, projectPath);
  if (!fs.existsSync(resolvedPath)) {
    return { valid: false, message: 'Project path does not exist.' };
  }

  let stats;
  try {
    stats = fs.statSync(resolvedPath);
  } catch {
    return { valid: false, message: 'Unable to inspect the project path.' };
  }
  if (!stats.isDirectory()) {
    return { valid: false, message: 'Project path is not a directory.' };
  }

  return { valid: true, path: resolvedPath };
}

function scanProject(projectPath, workingDirectory = process.cwd()) {
  const validation = validateProjectPath(projectPath, workingDirectory);
  if (!validation.valid) {
    throw new ProjectPathError(validation.message);
  }

  const files = [];
  const discoveredPaths = new Set();
  const canonicalRoot = fs.realpathSync(validation.path);

  function readDirectory(directoryPath) {
    try {
      return fs.readdirSync(directoryPath, { withFileTypes: true })
        .sort((left, right) => left.name.localeCompare(right.name))
        .map((entry) => ({ entry, entryPath: path.join(directoryPath, entry.name) }));
    } catch {
      throw new ProjectPathError('Unable to read the project directory.');
    }
  }

  const pending = readDirectory(canonicalRoot).reverse();
  while (pending.length) {
    const { entry, entryPath } = pending.pop();
    if (entry.isDirectory()) {
      if (!IGNORED_DIRECTORY_NAMES.has(entry.name.toLowerCase())) {
        const children = readDirectory(entryPath);
        for (let index = children.length - 1; index >= 0; index--) pending.push(children[index]);
      }
      continue;
    }

    if (!entry.isFile() || path.extname(entry.name) !== '.js') continue;

    const relativePath = normalizePath(path.relative(canonicalRoot, entryPath));
    if (!discoveredPaths.has(relativePath)) {
      discoveredPaths.add(relativePath);
      files.push({ path: relativePath, extension: '.js' });
    }
  }

  return {
    projectPath: normalizePath(validation.path),
    canonicalRoot,
    files
  };
}

function main(argumentsList = process.argv.slice(2)) {
  const verbose = argumentsList.includes('--verbose');
  const projectPath = argumentsList.find((argument) => argument !== '--verbose');

  try {
    const { analyzeProjectWithDiagnostics } = require('./analyzer');
    const result = analyzeProjectWithDiagnostics(projectPath);
    process.stdout.write(`${JSON.stringify(result.output, null, 2)}\n`);

    if (verbose) {
      for (const { file, code, message } of result.output.diagnostics) {
        process.stderr.write(`${file}: ${code}: ${message}\n`);
      }
    }
  } catch (error) {
    console.error(error instanceof ProjectPathError ? error.message : 'Analyzer failed before producing validated output.');
    return 1;
  }

  return 0;
}

module.exports = {
  IGNORED_DIRECTORY_NAMES,
  main,
  normalizePath,
  scanProject,
  validateProjectPath
};

if (require.main === module) {
  process.exitCode = main();
}
