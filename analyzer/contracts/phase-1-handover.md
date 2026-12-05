# Analyzer 2.0 integration handover

The public analyzer emits validated schema 2.0 JSON. It discovers supported
JavaScript files, parses them with Babel, extracts entities and relationships,
and runs the three baseline detectors against the taint analysis. The Finding
Builder records the selected path and registry metadata. The serializer checks
the authoritative JSON Schema and semantic references before returning output.

The analyzer loads `schemas/analyzer.schema.json` when compiling its output
validator and `rule-registry.json` when resolving finding metadata. Both files
are required at runtime under the repository's `contracts/threatflow-contracts/`
directory. The test suite also uses that pack's analyzer fixtures. The shared
files are currently untracked. A clean checkout of the analyzer commit alone
needs the matching contract pack before running the analyzer or its full tests.

## Acceptance status

| Area | Status |
|---|---|
| Analyzer Phase 1 | Complete. All analyzer tests and live 2.0 output checks passed. |
| Graph engine migration | Pending with Ravish. |
| Backend migration | Pending with Jayant. |
| Shared contract publication | Pending team coordination. |
| Full end-to-end application integration | Unverified. |

## Run and verify

From `analyzer/`, install the locked dependencies with `npm ci` if needed.
The package requires Node.js 18 or newer.

```powershell
npm.cmd test
node scanner.js ./test/fixtures/pipeline-vulnerable
node scanner.js ./test/fixtures/pipeline-safe
node scanner.js ./test/fixtures/pipeline-malformed --verbose
```

For the programmatic interface, call `require('./analyzer').analyzeProject(path)`
from the analyzer directory. `analyzeProjectWithDiagnostics(path)` retains
the wrapper with `output` and `parseErrors`. The CLI writes one JSON document
to stdout. Optional verbose diagnostics use stderr. A fatal invocation or
invalid output produces a nonzero CLI exit or throws programmatically.

## Generated examples

These files are unedited CLI stdout generated from the analyzer's repository
test projects. They are separate from the shared mock fixtures. Each example
passed the 2.0 schema and semantic validation. Two identical runs per project
produced byte-identical output.

| Example | Source project under `test/fixtures/` | Coverage | Parsed / discovered | Findings |
|---|---|---|---:|---:|
| [vulnerable.json](examples/vulnerable.json) | `pipeline-vulnerable` | COMPLETE | 1 / 1 | 3 |
| [safe.json](examples/safe.json) | `pipeline-safe` | COMPLETE | 1 / 1 | 0 |
| [partial.json](examples/partial.json) | `pipeline-malformed` | PARTIAL | 1 / 2 | 1 |

The vulnerable example contains `SQL_INJECTION` (CWE-89),
`COMMAND_INJECTION` (CWE-78), and `CODE_EXECUTION` (CWE-95).
The partial example retains a SQL finding from the parsed file and
reports `PARSE_ERROR` for the failed file. Only the three baseline rules run.

## Breaking changes from 1.0

| Area | 2.0 behavior |
|---|---|
| Project | Only `project.name` is public. File references are project-relative. |
| Files and summary | Files have `PARSED` or `FAILED` status. `filesAnalyzed` counts parsed files. Variable and relationship totals are present. |
| Ownership | Sources and sinks have nullable `functionId` with matching structural ownership edges when known. |
| Findings | Findings carry confidence, CWE IDs, detection method, `routeIds`, and nullable `flow`. A single known route has a display string. |
| Coverage | Diagnostics and actual enabled rule IDs are included in the payload. Partial coverage is distinct from a complete scan with zero findings. |

Taint findings identify their source and sink entities and carry an ordered
sequence of adjacent data-flow nodes. Structural ownership edges are separate
from flow. A standalone pattern or configuration finding uses a verified
location and nonempty evidence with null flow and no fabricated taint entities
or links. Advanced candidates can carry verified flow or stand alone. The
standalone serialization tests use synthetic candidates. No standalone
detector is active in Phase 1.

## Integration responsibilities

**Jayant, backend.** Update the handoff in
`backend/src/services/mockAnalyzer.js` and `backend/src/routes/scan.js`
alongside the graph cutover. Preserve the validated 2.0 analyzer payload,
including diagnostics, coverage, nullable fields, and scan-local finding IDs
through the API and storage. In `backend/src/services/store.js`, keep any
storage key separate from the analyzer finding ID so graph and AI references
can be resolved within the scan. Preserve the distinction between a valid
partial scan, a valid empty scan, and a fatal failure. Package the agreed
shared contract with the analyzer deployment.

**Ravish, graph engine.** Update `graph-engine/src/graphBuilder.js` to
accept and validate 2.0. Update `graph-engine/src/pathAnalyzer.js` to consume
explicit flow IDs, route IDs, and ownership relationships. Keep standalone
findings visible without creating an attack path. Align
`graph-engine/src/index.js` with the graph 2.0 output contract and agree on
downstream classification for unresolved expected flow.

The checkpoint passed fresh analyzer output directly to the backend service
adapter. The checked-out graph engine rejected it with
`Unsupported schema version: 2.0. Expected "1.0".`
No HTTP deployment was tested. This version gate blocks the current live scan
handoff. Analyzer Phase 1 acceptance is independent of that downstream work.

## Verification and limitations

`npm.cmd test` reported 147 passed, 0 failed, and 0 skipped, compared with the
Phase 0 baseline of 123 passing tests. Tests cover the three baseline rules,
standalone construction and deduplication, invalid references and input, fatal
and partial scans, deterministic IDs, and static scanning.

IDs are scan-local and deterministic for identical input. Discovery and
taint coverage retain the existing supported scope. COMPLETE describes scan
completion within that scope and does not imply exhaustive detection. The
baseline confidence setting is provisional. The analyzer emits structured
references and textual evidence, with no AI code excerpts.
