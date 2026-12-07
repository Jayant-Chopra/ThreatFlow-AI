# Jayant backend status and remaining work

## Implemented

- Project API: `GET /api/projects` and `POST /api/projects/upload`.
- Scan API: queued scan creation, scan listing/details, findings, and graph retrieval.
- Scan pipeline consumes analyzer schema `2.0` and graph-engine schema `2.0` output.
- Scan lifecycle is `QUEUED` → `RUNNING` → `COMPLETED` or `FAILED`.
- PostgreSQL persistence through Prisma stores project and scan metadata, the complete analyzer/graph JSON payloads, and normalized finding rows.
- Versioned initial PostgreSQL migration and a local PostgreSQL Compose service.
- In-memory adapter remains available for tests and deliberate local use.
- Uploaded archives are extracted into controlled backend storage after path, symlink, entry-count, and expanded-size checks. Uploaded code is never executed.
- Legacy frontend routes remain as compatibility adapters; path-based scan requests can resolve only to registered demo projects.

## Runtime behavior

The v2 scan request is `{ "projectId": "..." }` and returns HTTP 202 with a queued scan ID. Analysis runs in an in-process worker over the persistent PostgreSQL queue. Jobs are claimed with `FOR UPDATE SKIP LOCKED`; queued scans survive restart, and interrupted `RUNNING` scans are returned to `QUEUED`. Completed scan output and findings are written in one database transaction. The analyzer itself is synchronous CPU work, so a separate worker process may still be preferable at larger scale.

For durable local development, configure `DATABASE_URL`, set `USE_IN_MEMORY_DB=false`, start the Compose PostgreSQL service, and run `npm run prisma:migrate:deploy` from `backend/`. Without a database URL, or with `USE_IN_MEMORY_DB=true`, scans are held in memory and disappear at restart.

## Remaining backend decisions

- Choose and approve an AI provider/model before implementing real AI analysis. The shared AI schemas exist, but no provider is selected; the backend must not silently return canned fixture output.
- Decide whether scan execution should move from the current in-process runner to a durable queue/worker for deployment.
- Add deployment-specific authentication, authorization, retention, and upload quotas before exposing uploads beyond trusted local use.
- Run PostgreSQL migrations through the target deployment environment and agree on backup/restore policy.

## Verification

- `npm test` runs HTTP and upload tests using the memory adapter.
- `npm run test:persistence` verifies PostgreSQL writes survive a Prisma reconnect; it requires `DATABASE_URL` and `USE_IN_MEMORY_DB=false`.
- `npm run check` runs the backend suite, Prisma validation, and client generation.