# ThreatFlow AI Frontend

React + Vite visual security dashboard for ThreatFlow AI (`Graph Schema 2.0` & backend REST API v2.0).

## Scripts

- `npm run dev` — Start Vite dev server on `http://localhost:5173` (proxies `/api` to backend `:3005`)
- `npm run lint` — Run `oxlint`
- `npm test` — Run contract tests (`node --test tests/contract.test.mjs`)
- `npm run build` — Build production bundle into `dist/`

## Structure

- `src/App.jsx` — Workspace shell & tab routing (`Summary`, `Flow Map`, `Issues`, `AI Fix`)
- `src/hooks/` — Live workspace scan, ZIP upload, and AI polling state
- `src/components/` — Frosted glass visual views, Bento widgets, ReactFlow graph, drawers, and shared badges
- `src/services/` — REST v2.0 API client (`api.js`), graph/finding helpers (`scanUtils.js`), and dev demo fixtures (`devFixtures.js`)
- `src/fixtures/contracts/` — Contract schema fixtures used by demo mode & contract tests
