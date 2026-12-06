const fs = require('node:fs');
const path = require('node:path');
const AdmZip = require('adm-zip');

const MAX_ZIP_ENTRIES = 10000;
const MAX_EXTRACTED_SIZE = 100 * 1024 * 1024;

function getUploadRoot() {
  const root = path.resolve(process.cwd(), 'uploads');
  fs.mkdirSync(root, { recursive: true });
  return root;
}

function sanitizeProjectName(name) {
  return String(name || 'project')
    .trim()
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .toLowerCase() || 'project';
}

function validateZipEntry(entry) {
  const entryName = String(entry.entryName || '').replace(/\\/g, '/');
  if (!entryName || entryName.includes('\0') || path.posix.isAbsolute(entryName)) {
    throw new Error(`Unsafe ZIP entry: ${entryName || 'empty path'}`);
  }

  const segments = entryName.split('/');
  if (segments.includes('..')) {
    throw new Error(`Unsafe ZIP entry: ${entryName}`);
  }

  const mode = Number(entry.attr || 0) >>> 16;
  if (mode && (mode & 0o170000) === 0o120000) {
    throw new Error(`Symlink ZIP entries are not allowed: ${entryName}`);
  }
}

function createUploadDirectory(projectName) {
  const safeName = sanitizeProjectName(projectName);
  const uploadRoot = getUploadRoot();
  const targetDir = path.join(uploadRoot, `${safeName}-${Date.now()}`);
  fs.mkdirSync(targetDir, { recursive: true });
  return targetDir;
}

function extractUploadedProject(file, projectName) {
  if (!file || !file.path) throw new Error('No uploaded file was provided.');

  const safeName = sanitizeProjectName(projectName || file.originalname || 'project');
  const targetDir = path.join(getUploadRoot(), `${safeName}-${Date.now()}`);
  const ext = path.extname(file.originalname || '').toLowerCase();

  if (ext === '.zip') {
    fs.mkdirSync(targetDir, { recursive: true });
    const zip = new AdmZip(file.path);
    const entries = zip.getEntries();

    if (entries.length > MAX_ZIP_ENTRIES) {
      throw new Error('ZIP archive contains too many entries.');
    }

    let extractedSize = 0;
    for (const entry of entries) {
      validateZipEntry(entry);
      if (!entry.isDirectory) extractedSize += entry.header?.size || entry.getData().length;
    }

    if (extractedSize > MAX_EXTRACTED_SIZE) {
      throw new Error('Extracted project exceeds the 100 MB size limit.');
    }

    zip.extractAllTo(targetDir, true);
    fs.unlinkSync(file.path);

    return { projectName: safeName, projectPath: targetDir, originalName: file.originalname };
  }

  if (!['.js', '.json'].includes(ext)) {
    throw new Error('Unsupported project file type.');
  }

  fs.mkdirSync(targetDir, { recursive: true });
  const destinationPath = path.join(targetDir, path.basename(file.originalname));
  fs.copyFileSync(file.path, destinationPath);
  fs.unlinkSync(file.path);

  return { projectName: safeName, projectPath: targetDir, originalName: file.originalname };
}

module.exports = {
  getUploadRoot,
  sanitizeProjectName,
  createUploadDirectory,
  extractUploadedProject,
};
