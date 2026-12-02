# ThreatFlow AI — Shared integration contracts

**Status: Proposed team baseline; not yet implemented or approved.** All JSON fixtures in this pack are synthetic development/test data, not live scan results. The target is 15 mandatory rules and 20 full-scope rules. Only the original three rules are established baseline implementations from the earlier audit. The LLM provider remains undecided.

## 1. Contract ownership

| Owner | Produces | Consumes |
|---|---|---|
| Lakshay | Analyzer output, rule metadata, redacted code evidence | Analyzer schema, AI input schema |
| Ravish | Graph output, attack paths, risk summary, chokepoints | Analyzer output and rule registry |
| Jayant | Scan API, database persistence, AI input assembly and AI output | Analyzer, graph and AI schemas |
| She | Dashboard, scan history, AI and report UI | Backend API responses and graph/AI fixtures |

Agree to these interfaces together, then develop independently. Store the pack in a shared `contracts/` directory in the repository. Do not make unrelated production changes just to match an example. Never silently serve a fixture when a real request fails.

## 2. Version policy

Analyzer and graph use **2.0** because the proposed finding structure, required fields and nullability differ from the existing 1.0 contract. This is a deliberate breaking change, not an assertion that the repository already supports it. The AI interface starts at 1.0 independently. Coordinate a migration, or explicitly adapt legacy analyzer 1.0 responses until all consumers migrate. Do not relabel old JSON as 2.0 without transforming it. Preserve the original 123 analyzer and 33 graph tests as regression baselines; update contract-specific assertions only with justified migration tests. The actual merged repository has not been inspected while preparing this pack.

## 3. Analyzer contract (Lakshay → Jayant and Ravish)

Schema: `schemas/analyzer.schema.json`. Main mock: `fixtures/analyzer-mixed.json`.

- IDs are unique within one scan across entity collections. The backend supplies the scan ID; never treat `finding_001` as globally unique.
- All file paths are project-relative with forward slashes; no absolute local paths. Lines are one-based. `filesAnalyzed` counts successfully parsed files, not all discovered files. Other summary counts equal array lengths.
- `coverage.enabledRuleIds` lists actual enabled rules, not planned rules. COMPLETE means the supported scan finished without known file failures; it does not imply exhaustive vulnerability detection. PARTIAL means analysis is incomplete, with diagnostics. A partial scan is not a clean bill of health.
- `findings[].detectionMethod` identifies TAINT, PATTERN, CONFIGURATION or ADVANCED. `confidence` is separate from severity. CWE IDs and type come from the registry; applicability still depends on evidence.
- `flow` is null for standalone findings. When present, `sourceId` and `sinkId` reference entities; `nodeIds` gives the exact ordered source-to-sink sequence. Each adjacent pair must have a compatible data-flow edge. Do not infer flow by matching display strings. `source` and `sink` remain nullable display fields. For advanced findings, flow is present only when supported by actual evidence.
- `routeIds` lists every statically supported associated route. `route` is a display string for a single known route, otherwise null; do not guess one from multiple candidates. A route ID must exist in routes. Dynamic paths can be null.
- Function ownership uses nullable `functionId` and explicit FUNCTION_TO_SOURCE / FUNCTION_TO_SINK relationships. These are structural relationships, not taint propagation edges. ROUTE_TO_FUNCTION is also structural. Only ASSIGNMENT, VARIABLE_TO_VARIABLE and DATA_FLOW are taint edges in the baseline.
- Findings with no verified flow still require an accurate file, line and nonempty evidence. Redact secret values from findings and logs.
- JSON schema checks shape. Add semantic validation for references, IDs, path adjacency, registry consistency, ownership and summary counts. Unknown schema versions should fail clearly.

The mixed mock has one taint-based SQL injection and one standalone TLS configuration finding. It illustrates the two fundamentally different finding shapes. It is not intended to test every rule. `rule-registry.json` enumerates all 20 planned types, including the 15 mandatory rules.

## 4. Graph contract (Ravish → Jayant and She)

Schema: `schemas/graph.schema.json`. Main mock: `fixtures/graph-mixed.json`.

- Nodes and edges follow a React Flow-compatible shape (`id`, `type`, `data`, `position`; `source`, `target`). Frontend should register the node types or map them to supported components.
- Each graph node references an analyzer entity via `data.entityId`. Node and edge IDs must be unique. Every edge endpoint must exist.
- An attack path references a real finding, with ordered `nodeIds` and ordered `edgeIds`; every edge must connect the corresponding adjacent nodes. An associated route must be grounded in analyzer relationships. A source-to-sink-only path may have `routeId: null`. Multiple validated routes may produce multiple paths for one finding. Do not invent links based on file/line proximity.
- `standaloneFindingIds` identifies findings with no flow; `unresolvedFindingIds` identifies findings whose expected flow could not be represented. These lists are disjoint from each other and from findings with valid attack paths. Each finding must be represented in one of these categories. Standalone findings remain visible as graph finding nodes and count toward risk.
- Risk summary is deterministic: count each finding once by severity, count paths separately, overall severity is the maximum finding severity (null for zero findings). No invented probability or numerical score. A future score requires a documented algorithm.
- Chokepoints: only shared internal nodes in at least two distinct attack paths, excluding route entry and finding endpoints. Count unique path IDs; all references must exist. The single-path fixture has no chokepoints.

## 5. AI contracts (Lakshay + Ravish → Jayant → She)

Schemas: `schemas/ai-input.schema.json`, `schemas/ai-output.schema.json`.

`fixtures/ai-input.json` contains findings, graph path context, risk summary and minimal code evidence. The backend must derive this from a stored scan; do not accept arbitrary client-supplied AI context. If a finding has no path, pass an empty attackPaths array. Evidence IDs are unique within a scan; references are relative to that scan. Only transmit necessary snippets with authorization, redact detected secrets and treat code/comments as untrusted data. Never execute AI-generated code.

`fixtures/ai-completed.json` illustrates all four capabilities: explanation, remediation, attack-path explanation, and report. It explicitly uses provider `mock`; actual provider output must record real provider/model and prompt version. Suggested code is optional and must be reviewed, not automatically applied. A standalone finding has null attack-path explanation and empty pathIds. Do not invent vulnerabilities, file paths, risk scores, or attack steps. Validate every findingId, evidenceId and pathId against the input for that finding. Report priorities refer only to real findings. For an empty scan, return no insights and an honest report describing the limits of the scan. Model failure must not invalidate a completed scan.

AI lifecycle: QUEUED → RUNNING → COMPLETED or FAILED. QUEUED/RUNNING have empty insights, null report/error. FAILED has non-null error, empty insights and null report. COMPLETED has null error, a report, and one insight per finding. Record provider/model when available; never expose credentials. Persist results and avoid repeated paid requests. Mock provider is test-only. Provider selection is deliberately deferred.

## 6. Backend API contract (Jayant → She)

Proposed base URL in local dev: `http://127.0.0.1:3001`. The frontend should use its configured API URL. Routes below are proposed interfaces, not verified existing routes. Prefer JSON responses with HTTP status as the source of truth; no `success: true` on failure.

See `API.md` for precise request/response shapes. Scan IDs are generated on the backend and persisted in PostgreSQL. Persist analyzer and graph results together, and AI results independently so failures do not destroy scans. Do not require an LLM API key for ordinary scans. Enforce upload/path containment, size/time limits and access control appropriate to deployment. Never execute uploaded code. Client must not submit an arbitrary server filesystem path or an analyzer result as if it were a real scan.

## 7. Development and integration gates

1. Team reviews version, field names, API shapes and route/path semantics. Merge agreed contracts first.
2. Lakshay migrates analyzer and expands rules; Ravish builds graph consumers using mixed/safe fixtures; Jayant builds persistence and API/AI services; She builds UI with explicit mock mode. These can proceed in parallel.
3. Replace mocks with real output incrementally. Verify 8, 15, then 20 rules; 15 is mandatory, 20 is full target. A rule counts only when detection, negative tests, evidence and integration work.
4. Run live vulnerable and safe scans, partial parse errors, standalone findings, multiple route paths, invalid payloads, backend restart, AI failure and real provider tests. Check browser UI. Confirm mock mode never silently activates.

## 8. Pack verification and limitations

Six JSON Schemas and thirteen fixtures were generated and checked with Python jsonschema Draft 2020-12. Basic fixture entity-ID uniqueness, relationship references, graph path adjacency and AI finding references were checked. This is not a test of the actual repository, database, provider or browser. Full semantic checks, API implementation, and production acceptance remain team tasks. Examples use a deliberately small synthetic project and are not evidence of completed new rules. Difficulty and rule applicability remain bounded by the analyzer's supported APIs/patterns.
