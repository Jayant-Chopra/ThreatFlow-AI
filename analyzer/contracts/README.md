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
