const API_BASE = import.meta.env?.VITE_API_BASE_URL || '/api';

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

export async function checkBackendHealth() {
  try {
    const data = await requestJson('/health', { timeoutMs: 2500 });
    return data?.status === 'ok';
  } catch {
    return false;
  }
}

export async function listProjects() {
  const data = await requestJson('/projects', { timeoutMs: 8000 });
  return Array.isArray(data?.projects) ? data.projects : [];
}

export async function uploadProject(file) {
  const formData = new FormData();
  formData.append('file', file);
  return requestJson('/projects/upload', {
    method: 'POST',
    body: formData,
    timeoutMs: 30000,
  });
}

export async function createScan(projectId) {
  return requestJson('/scan', {
    method: 'POST',
    body: { projectId },
    timeoutMs: 10000,
  });
}

export async function listScans() {
  const data = await requestJson('/scans', { timeoutMs: 8000 });
  return Array.isArray(data?.scans) ? data.scans : [];
}

export async function getScan(scanId, { signal } = {}) {
  return requestJson(`/scans/${encodeURIComponent(scanId)}`, {
    timeoutMs: 10000,
    signal,
  });
}

async function pollUntilTerminal(
  fetcher,
  {
    onStatus,
    signal,
    initialDelayMs,
    maxDelayMs,
    maxAttempts,
    timeoutMessage,
    timeoutCode,
  }
) {
  let delay = initialDelayMs;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    const value = await fetcher();
    if (onStatus) onStatus(value);

    if (value.status === 'COMPLETED' || value.status === 'FAILED') {
      return value;
    }

    await sleep(delay, signal);
    delay = Math.min(Math.round(delay * 1.5), maxDelayMs);
  }

  throw new ApiError(timeoutMessage, {
    status: 408,
    code: timeoutCode,
  });
}

export function pollScanUntilTerminal(
  scanId,
  { onStatus, signal, initialDelayMs = 600, maxDelayMs = 4000, maxAttempts = 45 } = {}
) {
  return pollUntilTerminal(() => getScan(scanId, { signal }), {
    onStatus,
    signal,
    initialDelayMs,
    maxDelayMs,
    maxAttempts,
    timeoutMessage: 'Scan polling timed out before reaching a terminal state.',
    timeoutCode: 'SCAN_POLL_TIMEOUT',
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
        'AI analysis endpoints are not available on this backend instance yet. Live scan findings and Flow Map remain intact.',
        { status: 404, code: 'AI_ENDPOINT_UNAVAILABLE' }
      );
    }
    throw err;
  }
}

export async function getAiAnalysis(scanId, { signal } = {}) {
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

export function pollAiAnalysisUntilTerminal(
  scanId,
  { onStatus, signal, initialDelayMs = 800, maxDelayMs = 5000, maxAttempts = 40 } = {}
) {
  return pollUntilTerminal(
    async () => {
      const aiOutput = await getAiAnalysis(scanId, { signal });
      if (!aiOutput) {
        throw new ApiError('AI analysis job was not found for this scan.', {
          status: 404,
          code: 'AI_NOT_REQUESTED',
        });
      }
      return aiOutput;
    },
    {
      onStatus,
      signal,
      initialDelayMs,
      maxDelayMs,
      maxAttempts,
      timeoutMessage: 'AI analysis polling timed out before completion.',
      timeoutCode: 'AI_POLL_TIMEOUT',
    }
  );
}
