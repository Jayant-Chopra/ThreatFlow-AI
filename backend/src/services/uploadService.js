const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const AdmZip = require('adm-zip');

const MAX_ZIP_ENTRIES = 10000;
const MAX_EXTRACTED_SIZE = 100 * 1024 * 1024;

function getUploadRoot() {
  const root = path.resolve(__dirname, '../../uploads');
  fs.mkdirSync(root, { recursive: true });
  return root;
}

function sanitizeProjectName(name) {
  return String(name || 'project')
    .trim()
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 60)
    .toLowerCase() || 'project';
}

function validateZipEntry(entry) {
  const entryName = String(entry.entryName || '').replace(/\\/g, '/');
  if (!entryName || entryName.includes('\0') || path.posix.isAbsolute(entryName)) {
    const error = new Error(`Unsafe ZIP entry: ${entryName || 'empty path'}`);
    error.status = 400;
    throw error;
  }

  const segments = entryName.split('/');
  if (segments.includes('..')) {
    const error = new Error(`Unsafe ZIP entry: ${entryName}`);
    error.status = 400;
    throw error;
  }

  const mode = Number(entry.attr || 0) >>> 16;
  if (mode && (mode & 0o170000) === 0o120000) {
    const error = new Error(`Symlink ZIP entries are not allowed: ${entryName}`);
    error.status = 400;
    throw error;
  }
}

function createUploadDirectory(projectName) {
  const safeName = sanitizeProjectName(projectName);
  const uploadRoot = getUploadRoot();
  const targetDir = path.join(uploadRoot, `${safeName}-${randomUUID()}`);
  fs.mkdirSync(targetDir, { recursive: true });
  return targetDir;
}

function extractUploadedProject(file, projectName) {
  if (!file || !file.path) throw new Error('No uploaded file was provided.');

  const safeName = sanitizeProjectName(projectName || file.originalname || 'project');
  const targetDir = path.join(getUploadRoot(), `${safeName}-${randomUUID()}`);
  const ext = path.extname(file.originalname || '').toLowerCase();

  if (ext === '.zip') {
    try {
      const zip = new AdmZip(file.path);
      const entries = zip.getEntries();

      if (entries.length > MAX_ZIP_ENTRIES) {
        const error = new Error('ZIP archive contains too many entries.');
        error.status = 413;
        throw error;
      }

      let extractedSize = 0;
      for (const entry of entries) {
        validateZipEntry(entry);
        if (!entry.isDirectory) extractedSize += entry.header?.size ?? 0;
        if (extractedSize > MAX_EXTRACTED_SIZE) {
          const error = new Error('Extracted project exceeds the 100 MB size limit.');
          error.status = 413;
          throw error;
        }
      }

      fs.mkdirSync(targetDir, { recursive: true });
      zip.extractAllTo(targetDir, true);
      fs.unlinkSync(file.path);
      return { projectName: safeName, projectPath: targetDir, originalName: file.originalname };
    } catch (error) {
      fs.rmSync(targetDir, { recursive: true, force: true });
      fs.rmSync(file.path, { force: true });
      if (!error.status) error.status = 400;
      throw error;
    }
  }

  if (!['.js', '.json'].includes(ext)) {
    fs.rmSync(file.path, { force: true });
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
