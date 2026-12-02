# Analyzer contract utilities

The authoritative schema and registry live in the repository's
`contracts/threatflow-contracts/` directory. The analyzer resolves this path
relative to its own module, independent of the caller's working directory.
Deployments using these utilities must retain the same relative directory layout.
Schema and registry files load on first use. A missing or invalid contract
raises a configuration error instead of falling back to a bundled copy.

`validateAnalyzerOutput(output)` checks the target 2.0 shape, then verifies
scan-local IDs, file references, relationship endpoints, ownership, route
references, flow adjacency, finding metadata, scan coverage and summary counts.
It returns `{ valid, errors }`. All errors
identify the instance path, keyword and message. Schema errors also include a
schema path and keyword parameters. This utility does not infer missing links
or decide how a downstream graph should classify a finding with null flow.

## Public output migration to 2.0

The same CLI (`node scanner.js <project> [--verbose]`) and programmatic
entry points (`analyzeProject` and `analyzeProjectWithDiagnostics`) now return
2.0 by default. The diagnostics wrapper still returns `{ output, parseErrors }`.
Consumers of public 1.0 output need to upgrade together or supply a versioned
adapter. In particular, the checked-out graph engine currently accepts 1.0.

- `project` exposes only `name`. File references are project-relative, and
  `files[].status` records whether the file parsed.
- Sources and sinks include nullable `functionId` and verified ownership
  edges. Findings include registry metadata, confidence, all verified route
  IDs, and ordered flow IDs where applicable. The route display is null when
  no single known route can be displayed. Standalone findings use null flow.
- `diagnostics` carries file failures with safe messages. `coverage` reports
  actual rule execution and whether any discovered file failed. The summary
  counts parsed files and includes variable and relationship totals.
- Complete scans with zero findings still return `findings: []`. Partial
  scans retain results from parsed files. Syntax outside the supported parser
  is reported when a discovered file fails to parse. File discovery scope
  remains unchanged.
- The serializer validates the payload before returning it. A fatal failure
  throws from the programmatic entry point and exits the CLI nonzero without
  writing a JSON payload. Verbose diagnostic text is written to stderr.

`getImplementedRuleMetadata(type)` reads metadata from the shared registry for
the three baseline rule IDs. It returns `null` for other IDs, even when they
appear in the target schema or registry.
## Phase 8.3 integration verification

Run from the repository root:

```text
node analyzer/scanner.js analyzer/test/fixtures/phase6-mixed-vulnerable
node analyzer/scanner.js analyzer/test/fixtures/phase6-mixed-partial --verbose
node --test analyzer/test/*.test.js
```

Use a directory path relative to the working directory or an absolute
directory path. Successful CLI scans write schema 2.0 JSON to stdout and
exit 0, including when coverage is PARTIAL. With `--verbose`, sanitized
diagnostics also go to stderr. Invalid paths or fatal failures exit 1 and
write the error to stderr without producing analyzer JSON.

Import `analyzer/analyzer.js` for `analyzeProject(projectPath, workingDirectory?)`,
`analyzeProjectWithDiagnostics(projectPath, workingDirectory?)`,
`analyzeProjectWithEvidence(projectPath, workingDirectory?)`, and
`analyzeProjectWithVulnerabilityContext(projectPath, workingDirectory?)`.
The first returns the analyzer payload. The other calls expose that payload as
`output` alongside diagnostics or evidence. Optional evidence wrappers are
separate from the authoritative scan schema.

Pass the original in-memory vulnerability-context scan to
`selectEvidenceContext(scan, request, originatingOutput?)`. Use
`request.purpose` with `explanation`, `remediation`, `attack-path`, or
`report`. Detailed requests for scans with findings require `findingIds`.
The request can include `evidenceIds` and bounded `limits`. Unknown or foreign
references and invalid options fail validation. Optional excerpts may be
omitted. When mandatory context exceeds the budget the result is
`unavailable`. Selection does not reread the project.

The local contract pack declares analyzer and graph schema 2.0 and AI input
and output 1.0. Scan and error envelopes have no top-level version field.
Runtime reads the shared analyzer schema and rule registry. The shared
analyzer mixed, safe and partial mocks still validate structurally and
semantically. Their four-rule inventories describe mock scans. Use the
actual `coverage.enabledRuleIds` for live scans, which contain twenty rules.
Byte equivalence to the WhatsApp-distributed pack was not established.

The retained normal examples are in [examples](examples/) and the separate
selected contexts are in [AI evidence examples](examples/ai-evidence/).
The Phase 8.3 regeneration matched the retained evidence examples. A flow
preserves ordered analyzer relationships. Standalone findings have a null
flow and no fabricated input references. Route and function ownership is
only available when independently established. Coverage describes analysis
within supported scope. Zero findings does not establish project security.

The backend must bind scan-local IDs to the correct stored scan, validate
actual graph references, assemble AI input and validate and reconcile AI
output. The checked-in graph builder expects analyzer 1.0 and the backend
scan route uses its mock analyzer. Frontend demo fixtures include version
1.0. Validate those consumers against actual schema 2.0 specimens before
claiming end-to-end compatibility, AI generation, or persistence.
