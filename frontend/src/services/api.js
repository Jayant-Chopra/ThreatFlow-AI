import { adaptLegacyScanResponse } from './legacyAdapter.js';

const API_BASE = import.meta.env?.VITE_API_BASE_URL || '/api';

const LEGACY_BUILTIN_PROJECTS = [
  {
    id: 'legacy:test-project',
    name: 'Express AST Test Suite (Vulnerable)',
    projectName: 'test-project',
    projectPath: '../analyzer/test-project',
  },
  {
    id: 'legacy:demo-vuln-app',
    name: 'Demo Vulnerable App (backend/demo-vuln-app)',
    projectName: 'demo-vuln-app',
    projectPath: 'demo-vuln-app',
  },
  {
    id: 'legacy:pipeline-safe',
    name: 'Safe Clean Pipeline (0 Vulnerabilities)',
    projectName: 'pipeline-safe',
    projectPath: '../analyzer/test-project/safe',
  },
];

let backendProtocol = 'v2'; // 'v2' | 'v1-legacy'
const legacyProjects = [...LEGACY_BUILTIN_PROJECTS];
const legacyScanCache = new Map();
const legacyScanList = [];

export function getBackendProtocol() {
  return backendProtocol;
}

export function resetApiStateForTests() {
  backendProtocol = 'v2';
  legacyProjects.splice(0, legacyProjects.length, ...LEGACY_BUILTIN_PROJECTS);
  legacyScanCache.clear();
  legacyScanList.splice(0, legacyScanList.length);
}

export class ApiError extends Error {
  constructor(message, { status = 0, code = 'UNKNOWN_ERROR', details = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function parseErrorPayload(payload, status, statusText) {
  if (payload?.error && typeof payload.error === 'object') {
    return {
      code: payload.error.code || `HTTP_${status}`,
      message: payload.error.message || `Request failed with status ${status}`,
    };
  }
  if (typeof payload?.message === 'string' || typeof payload?.error === 'string') {
    return {
      code: payload.code || `HTTP_${status}`,
      message: payload.message || payload.error,
    };
  }
  return {
    code: `HTTP_${status}`,
    message: `Request failed with status ${status}${statusText ? `: ${statusText}` : ''}`,
  };
}

async function requestJson(path, { method = 'GET', body, headers = {}, timeoutMs = 15000, signal } = {}) {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  const combinedSignal = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal;

  let res;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      method,
      headers: body instanceof FormData ? headers : { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers },
      body: body instanceof FormData ? body : body !== undefined ? JSON.stringify(body) : undefined,
      signal: combinedSignal,
    });
  } catch (err) {
    if (err?.name === 'AbortError' && signal?.aborted) {
      throw new ApiError('Request was cancelled.', { status: 0, code: 'REQUEST_ABORTED' });
    }
    if (err?.name === 'TimeoutError' || err?.name === 'AbortError') {
      throw new ApiError('Request timed out while waiting for the backend server.', {
        status: 0,
        code: 'REQUEST_TIMEOUT',
      });
    }
    throw new ApiError(
      'Cannot connect to backend server. Ensure the backend API is running and reachable.',
      { status: 0, code: 'BACKEND_UNREACHABLE' }
    );
  }

  const payload = await res.json().catch(() => null);

  if (!res.ok) {
    const parsed = parseErrorPayload(payload, res.status, res.statusText);
    throw new ApiError(parsed.message, {
      status: res.status,
      code: parsed.code,
      details: payload,
    });
  }

  if (!payload) {
    throw new ApiError('Backend returned an empty JSON response.', {
      status: res.status,
      code: 'EMPTY_RESPONSE',
    });
  }

  return payload;
}

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new ApiError('Polling cancelled.', { status: 0, code: 'REQUEST_ABORTED' }));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new ApiError('Polling cancelled.', { status: 0, code: 'REQUEST_ABORTED' }));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function recordLegacyScan(adaptedScan) {
  legacyScanCache.set(adaptedScan.id, adaptedScan);
  const existingIdx = legacyScanList.findIndex((s) => s.id === adaptedScan.id);
  const entry = {
    id: adaptedScan.id,
    status: adaptedScan.status,
    createdAt: adaptedScan.createdAt,
  };
  if (existingIdx >= 0) {
    legacyScanList[existingIdx] = entry;
  } else {
    legacyScanList.unshift(entry);
  }
}

export async function checkBackendHealth() {
  try {
    const data = await requestJson('/health', { timeoutMs: 2500 });
    return data?.status === 'ok';
  } catch {
    return false;
  }
}

export async function listProjects() {
  try {
    const data = await requestJson('/projects', { timeoutMs: 8000 });
    backendProtocol = 'v2';
    return Array.isArray(data?.projects) ? data.projects : [];
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      backendProtocol = 'v1-legacy';
      return [...legacyProjects];
    }
    throw err;
  }
}

export async function uploadProject(file) {
  if (backendProtocol === 'v1-legacy') {
    const formData = new FormData();
    formData.append('project', file);
    const projectName = file?.name ? file.name.replace(/\.[^/.]+$/, '') : 'uploaded-project';
    formData.append('projectName', projectName);

    const payload = await requestJson('/upload', {
      method: 'POST',
      body: formData,
      timeoutMs: 30000,
    });

    const adapted = adaptLegacyScanResponse(payload, { projectName: payload.projectName || projectName });
    recordLegacyScan(adapted);

    const projId = payload.projectId || `legacy:${Date.now()}`;
    const projEntry = {
      id: projId,
      name: `${payload.projectName || projectName} (Uploaded)`,
      projectName: payload.projectName || projectName,
      projectPath: payload.projectPath,
    };
    legacyProjects.unshift(projEntry);

    return { ...projEntry, _immediateScan: adapted };
  }

  const formData = new FormData();
  formData.append('file', file);
  return requestJson('/projects/upload', {
    method: 'POST',
    body: formData,
    timeoutMs: 30000,
  });
}

export async function createScan(projectId) {
  if (backendProtocol === 'v1-legacy') {
    const target = legacyProjects.find((p) => p.id === projectId) || LEGACY_BUILTIN_PROJECTS[0];
    const payload = await requestJson('/scan', {
      method: 'POST',
      body: {
        projectName: target.projectName,
        projectPath: target.projectPath,
      },
      timeoutMs: 15000,
    });

    const adapted = adaptLegacyScanResponse(payload, { projectName: target.projectName });
    recordLegacyScan(adapted);
    return { scanId: adapted.id, status: 'COMPLETED', _immediateScan: adapted };
  }

  return requestJson('/scan', {
    method: 'POST',
    body: { projectId },
    timeoutMs: 10000,
  });
}

export async function listScans() {
  if (backendProtocol === 'v1-legacy') {
    return [...legacyScanList];
  }

  try {
    const data = await requestJson('/scans', { timeoutMs: 8000 });
    return Array.isArray(data?.scans) ? data.scans : [];
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      backendProtocol = 'v1-legacy';
      return [...legacyScanList];
    }
    throw err;
  }
}

export async function getScan(scanId, { signal } = {}) {
  if (backendProtocol === 'v1-legacy' && legacyScanCache.has(scanId)) {
    return legacyScanCache.get(scanId);
  }

  const data = await requestJson(`/scans/${encodeURIComponent(scanId)}`, {
    timeoutMs: 10000,
    signal,
  });

  if (data && !data.analyzer && Array.isArray(data.findings)) {
    return adaptLegacyScanResponse(data);
  }
  return data;
}

export async function getScanFindings(scanId, { signal } = {}) {
  return requestJson(`/scans/${encodeURIComponent(scanId)}/findings`, {
    timeoutMs: 10000,
    signal,
  });
}

export async function getScanGraph(scanId, { signal } = {}) {
  return requestJson(`/scans/${encodeURIComponent(scanId)}/graph`, {
    timeoutMs: 10000,
    signal,
  });
}

export async function pollScanUntilTerminal(
  scanId,
  { onStatus, signal, initialDelayMs = 600, maxDelayMs = 4000, maxAttempts = 45 } = {}
) {
  if (backendProtocol === 'v1-legacy' && legacyScanCache.has(scanId)) {
    const cached = legacyScanCache.get(scanId);
    if (onStatus) onStatus(cached);
    return cached;
  }

  let delay = initialDelayMs;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    const scan = await getScan(scanId, { signal });
    if (onStatus) onStatus(scan);

    if (scan.status === 'COMPLETED' || scan.status === 'FAILED') {
      return scan;
    }

    await sleep(delay, signal);
    delay = Math.min(Math.round(delay * 1.5), maxDelayMs);
  }

  throw new ApiError('Scan polling timed out before reaching a terminal state.', {
    status: 408,
    code: 'SCAN_POLL_TIMEOUT',
  });
}

export async function triggerAiAnalysis(scanId) {
  try {
    return await requestJson(`/scans/${encodeURIComponent(scanId)}/ai-analysis`, {
      method: 'POST',
      body: {},
      timeoutMs: 15000,
    });
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      throw new ApiError(
        'The current backend server (v1) does not have AI endpoints enabled yet. Scan findings and visual flow map are live; AI insights will work automatically once backend v2.0 AI routes are deployed.',
        { status: 404, code: 'AI_ENDPOINT_NOT_ON_V1_BACKEND' }
      );
    }
    throw err;
  }
}

export async function getAiAnalysis(scanId, { signal } = {}) {
  if (backendProtocol === 'v1-legacy') {
    return null;
  }
  try {
    return await requestJson(`/scans/${encodeURIComponent(scanId)}/ai-analysis`, {
      timeoutMs: 10000,
      signal,
    });
  } catch (err) {
    if (err instanceof ApiError && err.status === 404 && (err.code === 'AI_NOT_REQUESTED' || err.code === 'HTTP_404')) {
      return null;
    }
    throw err;
  }
}

export async function getAiReport(scanId, { signal } = {}) {
  return requestJson(`/scans/${encodeURIComponent(scanId)}/ai-report`, {
    timeoutMs: 10000,
    signal,
  });
}

export async function pollAiAnalysisUntilTerminal(
  scanId,
  { onStatus, signal, initialDelayMs = 800, maxDelayMs = 5000, maxAttempts = 40 } = {}
) {
  let delay = initialDelayMs;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    const aiOutput = await getAiAnalysis(scanId, { signal });
    if (!aiOutput) {
      throw new ApiError('AI analysis job was not found for this scan.', {
        status: 404,
        code: 'AI_NOT_REQUESTED',
      });
    }
    if (onStatus) onStatus(aiOutput);

    if (aiOutput.status === 'COMPLETED' || aiOutput.status === 'FAILED') {
      return aiOutput;
    }

    await sleep(delay, signal);
    delay = Math.min(Math.round(delay * 1.5), maxDelayMs);
  }

  throw new ApiError('AI analysis polling timed out before completion.', {
    status: 408,
    code: 'AI_POLL_TIMEOUT',
  });
}
