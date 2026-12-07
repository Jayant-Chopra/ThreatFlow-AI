# ThreatFlow AI Backend

This directory contains the backend for the ThreatFlow AI platform. It is responsible for the Jayant backend responsibilities from the first evaluation plan:

- project upload and extraction
- scan lifecycle management
- structured findings persistence
- attack graph and risk summary responses
- Prisma-ready data model for PostgreSQL

## Quick start

```bash
cd backend
npm install
npm run prisma:generate
npm start
```

The checked-in Compose file provides a local PostgreSQL 16 database. To enable
durable storage, copy `.env.example` to `.env`, start PostgreSQL, and apply the
checked-in migrations:

```bash
cp .env.example .env
docker compose up -d postgres
npm run prisma:generate
npm run prisma:migrate:deploy
npm start
```

Use `npm run db:down` to stop the local database without deleting its volume.
Set `USE_IN_MEMORY_DB=true` to deliberately run without PostgreSQL. If
`DATABASE_URL` is absent, the backend also uses its in-memory adapter; those
projects and scans are lost on restart. Never use the Compose development
credentials outside local development.

For schema development, use `npm run prisma:migrate -- --name <change-name>`.
`npm run prisma:validate` checks the Prisma schema. On startup, the backend
connects to PostgreSQL, registers built-in projects idempotently, and marks
interrupted running scans as queued so the worker can resume them. The worker
claims PostgreSQL jobs with `FOR UPDATE SKIP LOCKED`, allowing multiple backend
instances to share the queue safely. Scan completion stores analyzer JSON,
graph JSON, and normalized finding rows in one database transaction.

## Main endpoints

- GET /api/health
- GET /api/projects
- POST /api/projects/upload
- GET /api/scans
- POST /api/scan
- GET /api/scans/:id
- GET /api/scans/:id/findings
- GET /api/scans/:id/graph
- Legacy compatibility: POST /api/upload and POST /api/scan with registered demo paths

The v2 scan request accepts a server-registered `projectId`; it does not accept
arbitrary filesystem paths. ZIP uploads are extracted under `backend/uploads`
after archive path, symlink, entry-count, and expanded-size checks. Uploaded
source code is analyzed statically and is never executed.

## Validation

```bash
npm test
npm run prisma:validate
npm run prisma:generate
npm run test:persistence
```

The HTTP and upload tests use the in-memory adapter and do not require a running
PostgreSQL server. Run `npm run test:persistence` with `DATABASE_URL` set and
`USE_IN_MEMORY_DB=false` to verify records survive a database reconnect.

## Notes

This backend is intentionally separated from the analyzer and graph-engine modules so each team stream remains independent while still integrating through a shared contract.
