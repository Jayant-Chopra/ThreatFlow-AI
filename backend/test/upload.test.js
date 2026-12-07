const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const AdmZip = require('adm-zip');

const { createUploadDirectory, extractUploadedProject, getUploadRoot } = require('../src/services/uploadService');

test('upload service creates a project upload root', () => {
  const uploadRoot = getUploadRoot();
  assert.ok(uploadRoot.endsWith('/uploads') || uploadRoot.endsWith('uploads'));
  assert.ok(fs.existsSync(uploadRoot));

  const projectDir = createUploadDirectory('demo-project');
  assert.ok(fs.existsSync(projectDir));
  assert.match(path.basename(projectDir), /demo-project/);
});

test('upload service extracts a safe ZIP into its controlled upload directory', () => {
  const zipPath = path.join(os.tmpdir(), `threatflow-safe-${Date.now()}.zip`);
  const zip = new AdmZip();
  zip.addFile('src/index.js', Buffer.from('const safe = true;'));
  zip.writeZip(zipPath);

  const result = extractUploadedProject({ path: zipPath, originalname: 'sample.zip' }, 'sample');
  assert.equal(fs.readFileSync(path.join(result.projectPath, 'src/index.js'), 'utf8'), 'const safe = true;');
  assert.ok(result.projectPath.startsWith(getUploadRoot()));
  fs.rmSync(result.projectPath, { recursive: true, force: true });
});

test('upload service rejects ZIP path traversal and removes the temporary archive', () => {
  const zipPath = path.join(os.tmpdir(), `threatflow-malicious-${Date.now()}.zip`);
  const zip = new AdmZip();
  zip.addFile('safe.txt', Buffer.from('must not escape'));
  const archive = zip.toBuffer();
  const safeName = Buffer.from('safe.txt');
  const traversalName = Buffer.from('../a.txt');
  let nameOffset = archive.indexOf(safeName);
  while (nameOffset !== -1) {
    traversalName.copy(archive, nameOffset);
    nameOffset = archive.indexOf(safeName, nameOffset + traversalName.length);
  }
  fs.writeFileSync(zipPath, archive);

  assert.throws(
    () => extractUploadedProject({ path: zipPath, originalname: 'malicious.zip' }, 'malicious'),
    /Unsafe ZIP entry/
  );
  assert.equal(fs.existsSync(zipPath), false);
});
