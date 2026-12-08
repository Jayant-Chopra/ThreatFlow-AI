# Analyzer quickstart and integration handover

The analyzer runs 20 implemented vulnerability rules on JavaScript and
returns schema 2.0 output. The package declares Node.js 18 or newer.
The release was verified on Node.js 24.13.0. The original frozen handover
baseline was `240a94f06dc49f33b0c256856f5d8905ee74e7d8`.

## Quickstart

From the repository root in PowerShell:

```powershell
npm.cmd ci --prefix analyzer
node analyzer/scanner.js analyzer/test/fixtures/phase6-mixed-vulnerable
node analyzer/scanner.js analyzer/test/fixtures/phase6-mixed-partial --verbose
node analyzer/scanner.js 'C:\path\to\approved-project'
node --test analyzer/test/*.test.js
```

From the analyzer directory:

```powershell
Set-Location analyzer
node scanner.js test/fixtures/phase6-mixed-vulnerable
npm.cmd test
```

The runtime needs `contracts/threatflow-contracts/rule-registry.json` and
`contracts/threatflow-contracts/schemas/analyzer.schema.json` alongside the
analyzer directory at the repository level. The analyzer resolves these
relative to its module. Tests also use the shared graph and AI schemas and
fixtures. These files are included in the repository's shared contract pack.

The CLI accepts one project directory and the optional `--verbose` flag.
Relative paths resolve from the current working directory. Exit 0 emits
validated schema 2.0 JSON on stdout, including for empty projects and
`PARTIAL` scans. Verbose diagnostics go to stderr. Invalid or inaccessible
project directories and fatal failures exit 1 with an error on stderr and
empty stdout. Recoverable file failures appear in `diagnostics` and can
leave valid findings from other files. `COMPLETE` means the analysis
finished within its supported scope. `PARTIAL` means that diagnostics
or unanalyzed discovered files limited coverage. Preserve any verified
findings and diagnostics from those scans. Zero findings does not prove
security.

Variable records use the first valid declaration line when available. An
assignment-only record uses the first available assignment or update line.
The analyzer reads the actual source coordinate and keeps the record's
binding and references. If all recorded sites lack a valid line, schema
validation reports a fatal error.

Interprocedural analysis expands supported local calls within fixed
recursion, depth, and context bounds. Dynamic dispatch, opaque call results,
and runtime configuration can leave security-sensitive values unresolved.
See the [rule documentation](../rules/README.md) for supported patterns and
analysis limits.

## Jayant · backend and AI evidence

Use a backend-approved directory and invoke the scanner with an argument
array rather than interpolating a shell command. Keep stdout and stderr
separate. Check the exit status before parsing stdout, validate the payload
as analyzer schema 2.0, and retain diagnostics and coverage. Store the
backend scan ID alongside the analyzer result and qualify finding and
evidence IDs with that scan. These IDs are deterministic within documented
scan scope.

Import the synchronous CommonJS functions from `analyzer/analyzer.js`.
Each scan accepts `(projectPath, workingDirectory?)` with string arguments.
The optional working directory defaults to `process.cwd()`. Fatal errors
throw. `analyzeProject` returns the validated scan.
`analyzeProjectWithDiagnostics` returns `{ output, parseErrors }`.
`analyzeProjectWithEvidence` adds `evidenceByFinding` and
`primaryEvidenceIds`. Use `analyzeProjectWithVulnerabilityContext` when
selection is needed. It adds `vulnerabilityContext` to the evidence wrapper.

From a Node.js script at the repository root:

```js
const {
  analyzeProjectWithVulnerabilityContext,
  selectEvidenceContext
} = require('./analyzer/analyzer');

const scan = analyzeProjectWithVulnerabilityContext(
  './analyzer/test/fixtures/phase6-mixed-vulnerable'
);
const finding = scan.output.findings.find(({ flow }) => flow !== null);
const report = selectEvidenceContext(scan, { purpose: 'report' });

if (finding) {
  const findingIds = [finding.id];
  const explanation = selectEvidenceContext(scan, { purpose: 'explanation', findingIds });
  const remediation = selectEvidenceContext(scan, { purpose: 'remediation', findingIds });
  const witness = selectEvidenceContext(scan, { purpose: 'attack-path', findingIds });
  // Consume the selected contexts and finding.flow from this scan.
}
```

`selectEvidenceContext(scan, request, originatingOutput?)` uses the original
in-memory scan. The last argument defaults to `scan.output`. Persisted or
reconstructed objects cannot be passed back in place of that scan. Select
before persisting and reuse the result without rescanning. Detailed requests
need `findingIds` when findings exist. Optional `evidenceIds` and `limits`
restrict selection. Invalid or foreign references and invalid limits throw.
A `bounded` result can omit findings or excerpts while preserving counts.
If mandatory context cannot fit, selection returns `unavailable` with a
reason. Retain the deterministic finding in either case.

The default selection allows up to eight findings, 24 evidence items,
16 KiB of evidence and 128 KiB of total context. See the
[limit table](../rules/README.md#phase-76-deterministic-evidence-selection)
and the implementation in
[selectEvidenceContext.js](../output/selectEvidenceContext.js).
Evidence comes from the same scan snapshot, uses sanitized project-relative
paths, and may be withheld. Treat source-derived text as untrusted data.

| Shared AI input 1.0 field | Responsible component |
| --- | --- |
| `schemaVersion`, `scanId` | Backend sets the envelope version and persistent scan ID. |
| `coverage`, `findings[].finding` | Analyzer supplies validated coverage and original finding metadata. |
| `findings[].codeEvidence` | Analyzer supplies `{ id, file, startLine, endLine, content, redacted }` items. Backend joins selected row `evidenceIds` to the selected evidence pool or uses `evidenceByFinding`. Empty arrays represent unavailable evidence. |
| `riskSummary`, `findings[].attackPaths` | Graph supplies actual graph context. Backend verifies finding ownership and uses empty paths where none exist. |

Complete nonempty AI input needs actual graph output and backend scan
association. Keep trusted instructions separate from evidence. Enforce
provider budgets independently of analyzer byte limits. Validate structured
AI responses against the shared schema and reconcile every finding, evidence
and graph-path ID to the originating scan. Check factual grounding separately
from schema validation. Preserve analyzer severity and confidence. Redaction
covers recognized forms and cannot guarantee output is safe to disclose.
Apply downstream privacy controls before storage, logging or provider calls.
AI failure leaves the deterministic scan intact.

## Ravish · graph engine

Consume analyzer schema 2.0 and reconcile entity IDs within the originating
scan. Sources and sinks have nullable `functionId`. Route links use
`routeIds`, which may be empty. The finding `route` display value is nullable.
Ownership edges are `ROUTE_TO_FUNCTION`, `FUNCTION_TO_SOURCE`, and
`FUNCTION_TO_SINK`. Flow edges are `ASSIGNMENT`, `VARIABLE_TO_VARIABLE`,
and `DATA_FLOW`. A flow contains `sourceId`, `sinkId`, and ordered `nodeIds`.
Preserve the endpoints and adjacency. Multiple findings may share entities
or a route while keeping distinct finding IDs.

Standalone findings have null `flow`, `source`, and `sink`. Keep them
visible without inventing relationships or graph paths. Preserve validated
findings from partial scans, severity, and confidence. The separately
fetched graph feature branch contains a schema 2.0 migration at `2572264`.
That teammate update does not establish end-to-end integration.

## Frontend · consume through the backend

Use `coverage.enabledRuleIds` as the operational inventory. Show the
finding title, rule ID, CWE, effective severity, confidence, location and
redacted evidence from the deterministic result. Distinguish a standalone
finding or unavailable attack path from a missing finding. Explain
`PARTIAL` with diagnostics, and distinguish zero findings within scope
from application security. Keep AI explanations and their availability
separate from deterministic findings. An AI failure can leave the scan
usable. A fatal analyzer failure yields no validated scan.

## Generated integration examples

| Example | Intended use |
| --- | --- |
| [Mixed vulnerable](examples/phase6-mixed-vulnerable.json), [safe](examples/phase6-mixed-safe.json), [partial](examples/phase6-mixed-partial.json) | Actual schema 2.0 CLI scans for all teammates. |
| [Cross-rule](examples/phase6-cross-rules.json), [standalone upload](examples/phase6-upload-standalone.json) | Actual CLI scans for shared entities and null-flow display. |
| [Explanation](examples/ai-evidence/flow-explanation.json), [credential remediation](examples/ai-evidence/standalone-credential.json), [cross-file witness](examples/ai-evidence/cross-file-witness.json) | Selected analyzer evidence for Jayant and Ravish. |
| [Report](examples/ai-evidence/mixed-vulnerable.json), [budget omission](examples/ai-evidence/budget-limited.json), [redaction](examples/ai-evidence/sensitive-data-regression.json) | Selected analyzer contexts for backend and frontend handling. |

The local shared analyzer and graph mocks are separate from these generated
examples. The shared AI lifecycle examples are synthetic response fixtures.
They contain no live provider output. Byte equivalence to the entire
WhatsApp-distributed pack has not been verified.

## Validation and ownership

`validateAnalyzerOutput(output)` in
[validateAnalyzerOutput.js](validateAnalyzerOutput.js) returns
`{ valid, errors }` after structural and semantic checks. The
[rules guide](../rules/README.md) gives the production inventory, CWE and
severity, supported conditions, limitations, and evaluation results.
Analyzer implementation, validation, evidence preparation, testing,
security hardening and measured performance are complete within documented
scope. Use stable checkouts. Analysis and evidence are bounded and static,
and privacy tests cover recognized sensitive forms.

Graph integration, backend orchestration and persistence, complete AI input
assembly, provider integration, AI response grounding, frontend integration
and full application acceptance remain downstream responsibilities.
