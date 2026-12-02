# Proposed REST API — frontend/backend handoff

Base URL configured per environment. All JSON bodies use `application/json` except uploads. IDs are opaque strings. All errors use `schemas/error.schema.json`, e.g. `fixtures/error.json`. A valid empty collection is always HTTP 200 with an empty array, never 404. 404 means the referenced resource does not exist or is not accessible.

| Method and route | Request | Success response |
|---|---|---|
| GET /api/health | none | 200 `{ "status": "ok" }` (liveness only) |
| GET /api/projects | none | 200 `{ "projects": [{ "id": "project_001", "name": "contract-demo" }] }` |
| POST /api/projects/upload | multipart field `file` (ZIP) | 201 `{ "id": "project_001", "name": "contract-demo" }` |
| POST /api/scan | `{ "projectId": "project_001" }` | 202 `{ "scanId": "scan_001", "status": "QUEUED" }` |
| GET /api/scans | none | 200 `{ "scans": [{ "id": "scan_001", "status": "COMPLETED", "createdAt": "2026-11-30T06:00:00Z" }] }` |
| GET /api/scans/:id | none | 200 full scan object; `schemas/scan.schema.json`, `fixtures/scan-completed.json` |
| GET /api/scans/:id/findings | none | 200 `{ "scanId": "scan_001", "findings": [...] }` (analyzer finding objects) |
| GET /api/scans/:id/graph | none | 200 graph object; `schemas/graph.schema.json` |
| POST /api/scans/:id/ai-analysis | `{}` | 202 AI output in QUEUED or RUNNING state; 200 existing COMPLETED result if already generated |
| GET /api/scans/:id/ai-analysis | none | 200 AI output; schema `ai-output.schema.json` |
| GET /api/scans/:id/ai-report | none | 200 `{ "scanId": "scan_001", "report": {...} }` (report object from AI output) |

Built-in demo projects should be registered server-side and returned by GET /api/projects. Do not send arbitrary absolute paths from the frontend. ZIP is a proposed upload format; backend must reject traversal entries, symlinks, oversized or unsupported uploads and extract into controlled per-project storage. No uploaded source code should be executed. Existing upload implementation may need an adapter.

Scan status: QUEUED / RUNNING / COMPLETED / FAILED. GET scan returns 200 for a known scan regardless of lifecycle state. QUEUED/RUNNING: analyzer, graph, completedAt, error are null. COMPLETED: analyzer, graph and completedAt present; error null. FAILED: error and completedAt present; analyzer and graph null. A completed partial analysis is distinguished via analyzer.coverage.status. GET findings and graph return 409 `SCAN_NOT_READY` unless scan completed; existing completed safe scan returns empty collections/graph. GET AI before generation returns 404 `AI_NOT_REQUESTED`; report not yet ready returns 409 `AI_NOT_READY`. AI generation requires a completed scan. Repeated POST during an active generation returns the same job; after FAILED it may retry subject to rate limits. Frontend polls GET status with bounded backoff and stops on terminal states. Scan creation and AI generation must not be represented as completed merely because they were queued.

Suggested error statuses: 400 malformed request or unsupported contract, 404 unknown resource, 409 invalid lifecycle state, 413 oversized upload, 429 rate limit, 500 unexpected internal error, 503 unavailable required service. Actual analyzer subprocess malformed output is an internal scan failure, not a valid zero-finding scan. Never return stack traces or credentials.

These API routes and asynchronous lifecycle are design choices for team approval. Existing synchronous scan APIs will need a coordinated adapter or migration. Frontend should implement loading, queued/running, empty, partial, error and completed states using these contracts; fixtures are explicit development-only inputs.
