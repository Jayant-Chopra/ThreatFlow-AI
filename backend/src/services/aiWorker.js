const { claimNextQueuedAiAnalysis, updateAiAnalysis } = require('./store');
const { validateAiOutput } = require('./aiContracts');
const { generateInsights, getProviderConfig, PROMPT_VERSION } = require('./aiProvider');

let started = false;
let stopping = false;
let loopPromise = null;
let wakeTimer = null;
let wakeCurrentWait = null;

function makeOutput(scanId, status, { provider = null, model = null, insights = [], report = null, error = null } = {}) {
  return {
    schemaVersion: '1.0',
    scanId,
    status,
    provider,
    model,
    promptVersion: PROMPT_VERSION,
    insights,
    report,
    error,
  };
}

function buildEmptyScanReport(input) {
  const coverage = input.coverage.status.toLowerCase();
  return makeOutput(input.scanId, 'COMPLETED', {
    report: {
      executiveSummary: 'The configured static analysis rules did not report findings for this scan.',
      prioritizedFindingIds: [],
      limitations: [
        `Analyzer coverage was ${coverage}; a clean result does not prove the project is free of vulnerabilities.`,
      ],
    },
  });
}

async function processAiJob({ scanId, input }) {
  try {
    if (!input) {
      const error = new Error('Stored analyzer context is unavailable for this scan.');
      error.code = 'AI_CONTEXT_UNAVAILABLE';
      throw error;
    }

    if (input.findings.length === 0) {
      const output = buildEmptyScanReport(input);
      validateAiOutput(output, input);
      await updateAiAnalysis(scanId, output);
      return;
    }

    const providerOutput = await generateInsights(input);
    const output = makeOutput(scanId, 'COMPLETED', {
      provider: providerOutput.provider,
      model: providerOutput.model,
      insights: providerOutput.insights,
      report: providerOutput.report,
    });
    validateAiOutput(output, input);
    await updateAiAnalysis(scanId, output);
  } catch (error) {
    const configured = getProviderConfig();
    const output = makeOutput(scanId, 'FAILED', {
      provider: configured?.provider ?? null,
      model: configured?.model ?? null,
      error: {
        code: error.code || 'AI_ANALYSIS_FAILED',
        message: error.message || 'AI analysis could not be completed.',
      },
    });
    await updateAiAnalysis(scanId, output);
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
      const job = await claimNextQueuedAiAnalysis();
      if (job) {
        await processAiJob(job);
        continue;
      }
    } catch (error) {
      console.error('AI worker failed to claim a job:', error.message);
    }
    if (!stopping) await waitForWork(pollIntervalMs);
  }
}

function startAiWorker({ pollIntervalMs = 750 } = {}) {
  if (started) return;
  started = true;
  stopping = false;
  loopPromise = runLoop(pollIntervalMs).finally(() => {
    started = false;
    loopPromise = null;
  });
}

function wakeAiWorker() {
  wakeCurrentWait?.();
}

async function stopAiWorker() {
  if (!started) return;
  stopping = true;
  wakeAiWorker();
  await loopPromise;
}

module.exports = { startAiWorker, wakeAiWorker, stopAiWorker };
