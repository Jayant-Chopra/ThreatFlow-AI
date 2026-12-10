const { analyzeProjectWithEvidence, analyzeAttackGraph } = require('./mockAnalyzer');
const { buildAiInput } = require('./aiContracts');
const {
  claimNextQueuedScan,
  completeScan,
  failScan,
} = require('./store');

let started = false;
let stopping = false;
let loopPromise = null;
let wakeTimer = null;
let wakeCurrentWait = null;

async function processScan({ scan, project }) {
  try {
    const evidenceResult = analyzeProjectWithEvidence({ projectName: project.name, projectPath: project.uploadPath });
    const analyzer = evidenceResult.output;
    if (!analyzer || analyzer.schemaVersion !== '2.0' || !Array.isArray(analyzer.findings)) {
      throw new Error('Analyzer returned an incompatible or malformed output payload.');
    }

    const graph = analyzeAttackGraph(analyzer);
    const aiInput = buildAiInput(scan.id, analyzer, graph, evidenceResult.evidenceByFinding);
    await completeScan(scan.id, {
      analyzer,
      graph,
      aiInput,
      summary: `Scan completed for ${project.name}`,
    });
  } catch (error) {
    try {
      await failScan(scan.id, error);
    } catch (persistError) {
      console.error('Unable to persist scan failure:', persistError.message);
    }
  }
}

function waitForWork(pollIntervalMs) {
  return new Promise((resolve) => {
    const finish = () => {
      clearTimeout(wakeTimer);
      wakeTimer = null;
      wakeCurrentWait = null;
      resolve();
    };
    wakeCurrentWait = finish;
    wakeTimer = setTimeout(finish, pollIntervalMs);
    wakeTimer.unref?.();
  });
}

async function runLoop(pollIntervalMs) {
  while (!stopping) {
    try {
      const job = await claimNextQueuedScan();
      if (job) {
        await processScan(job);
        continue;
      }
    } catch (error) {
      console.error('Scan worker failed to claim a job:', error.message);
    }
    if (!stopping) await waitForWork(pollIntervalMs);
  }
}

function startScanWorker({ pollIntervalMs = 500 } = {}) {
  if (started) return;
  started = true;
  stopping = false;
  loopPromise = runLoop(pollIntervalMs).finally(() => {
    started = false;
    loopPromise = null;
  });
}

function wakeScanWorker() {
  wakeCurrentWait?.();
}

async function stopScanWorker() {
  if (!started) return;
  stopping = true;
  wakeScanWorker();
  await loopPromise;
}

module.exports = { startScanWorker, wakeScanWorker, stopScanWorker };