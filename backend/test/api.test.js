const test = require('node:test');
const assert = require('node:assert/strict');

const { app } = require('../src');
const { initializeStore, disconnectStore } = require('../src/services/store');
const { builtInProjects } = require('../src/services/projectCatalog');
const { startScanWorker, stopScanWorker } = require('../src/services/scanWorker');
const { startAiWorker, stopAiWorker } = require('../src/services/aiWorker');

let server;
let baseUrl;

test.before(async () => {
  await initializeStore(builtInProjects);
  startScanWorker({ pollIntervalMs: 20 });
  startAiWorker({ pollIntervalMs: 20 });
  server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}/api`;
});

test.after(async () => {
  await stopAiWorker();
  await stopScanWorker();
  if (server) await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  await disconnectStore();
});

test('project list and completed scan use the analyzer and graph contracts', async () => {
  const projectResponse = await fetch(`${baseUrl}/projects`);
  assert.equal(projectResponse.status, 200);
  const { projects } = await projectResponse.json();
  const project = projects.find((item) => item.name === 'Safe Clean Pipeline');
  assert.ok(project);

  const createResponse = await fetch(`${baseUrl}/scan`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ projectId: project.id }),
  });
  assert.equal(createResponse.status, 202);
  const { scanId, status } = await createResponse.json();
  assert.equal(status, 'QUEUED');

  let scan;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const response = await fetch(`${baseUrl}/scans/${scanId}`);
    scan = await response.json();
    if (scan.status === 'COMPLETED' || scan.status === 'FAILED') break;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }

  assert.equal(scan.status, 'COMPLETED', JSON.stringify(scan.error));
  assert.equal(scan.analyzer.schemaVersion, '2.0');
  assert.equal(scan.graph.schemaVersion, '2.0');
  assert.ok(scan.completedAt);

  const notRequested = await fetch(`${baseUrl}/scans/${scanId}/ai-analysis`);
  assert.equal(notRequested.status, 404);
  assert.equal((await notRequested.json()).error.code, 'AI_NOT_REQUESTED');

  const findingsResponse = await fetch(`${baseUrl}/scans/${scanId}/findings`);
  assert.equal(findingsResponse.status, 200);
  assert.deepEqual((await findingsResponse.json()).findings, []);

  const aiRequest = await fetch(`${baseUrl}/scans/${scanId}/ai-analysis`, { method: 'POST' });
  assert.ok(aiRequest.status === 200 || aiRequest.status === 202);
  let aiOutput = await aiRequest.json();
  for (let attempt = 0; attempt < 100 && (aiOutput.status === 'QUEUED' || aiOutput.status === 'RUNNING'); attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 20));
    aiOutput = await (await fetch(`${baseUrl}/scans/${scanId}/ai-analysis`)).json();
  }
  assert.equal(aiOutput.status, 'COMPLETED');
  assert.deepEqual(aiOutput.insights, []);
  assert.ok(aiOutput.report.executiveSummary);

  const reportResponse = await fetch(`${baseUrl}/scans/${scanId}/ai-report`);
  assert.equal(reportResponse.status, 200);
  assert.equal((await reportResponse.json()).scanId, scanId);
});

test('unknown scan and unregistered filesystem paths are rejected', async () => {
  const missingScan = await fetch(`${baseUrl}/scans/not-a-scan`);
  assert.equal(missingScan.status, 404);

  const pathScan = await fetch(`${baseUrl}/scan`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ projectName: 'outside', projectPath: '/etc' }),
  });
  assert.equal(pathScan.status, 400);
  assert.equal((await pathScan.json()).error.code, 'UNSUPPORTED_PROJECT_PATH');
});

test('unsupported upload extensions return a client error', async () => {
  const form = new FormData();
  form.append('file', new Blob(['not a project archive']), 'payload.exe');
  const response = await fetch(`${baseUrl}/projects/upload`, { method: 'POST', body: form });
  assert.equal(response.status, 400);
  assert.equal((await response.json()).error.code, 'INVALID_REQUEST');
});