<div align="center">

# ThreatFlow AI

### See how code weaknesses connect to real attack paths.

ThreatFlow helps teams review JavaScript application security by tracing supported vulnerability findings from request entry points to risky operations, then presenting the evidence and possible remediation points in a visual workspace.

</div>

## Explore A Scan

| View | What it helps you answer |
| --- | --- |
| **Overview** | What did the scan find? How severe are the findings, and was coverage complete? |
| **Attack Graph** | How can untrusted request data reach a sensitive operation? Which routes and code locations are involved? |
| **Vulnerabilities** | What is the specific issue, where is it, what evidence supports it, and which CWE is associated with it? |
| **AI Remediation** | What does a finding mean, and what changes could reduce the risk? AI explanations are optional and kept separate from scanner findings. |

ThreatFlow also keeps scan history and can export a Markdown security report for sharing and review.

## Features

- **20 implemented security checks** across injection, cross-site scripting, server-side request forgery, path traversal, unsafe redirects, file uploads, insecure authentication and transport settings, hardcoded credentials, and other common JavaScript risks. The full catalog is in the [analyzer rule guide](analyzer/rules/README.md).
- **Evidence-backed attack paths** connect routes, handlers, request inputs, data flow, and sensitive sinks. Relationships are only shown when supported by analyzer evidence; missing links are not guessed.
- **Prioritization context** includes finding severity, risk summaries, attack paths, and shared chokepoints that may help teams identify fixes with broader impact.
- **Coverage visibility** distinguishes complete scans from partial scans and surfaces diagnostics so a lack of findings is not confused with complete coverage.
- **Optional AI explanations** use saved scan findings, graph paths, and redacted code evidence to provide additional context and remediation guidance.
- **Safe source handling** analyzes uploaded code without executing it.

## How It Works

```mermaid
flowchart LR
	A[Choose a demo project or upload source] --> B[Static security analysis]
	B --> C[Evidence-backed attack paths]
	C --> D[Review findings, coverage, and fix priorities]
	D -. optional .-> E[AI explanation and remediation]
```

1. Choose one of the included sample projects or upload a JavaScript project.
2. Review the overview, findings, and scan coverage.
3. Follow an attack path to inspect the route, source, and sensitive operation behind a finding.
4. Use the optional AI view for additional explanation, then export a report when ready.

## Supported Scope

ThreatFlow currently focuses on JavaScript projects, especially Node.js and Express applications. It performs static analysis: it does not run the application or confirm how it behaves in production. TypeScript and other languages are not currently in scope.

Findings are deterministic scanner results. AI output is supplemental guidance, not a source of new verified findings. When AI is not configured, scans and their findings remain usable; AI explanations for scans with findings are unavailable. Scans with no findings receive a deterministic report without an external model call.

## Privacy And Trust

- Uploaded source is analyzed as data and is never executed by the analyzer.
- ZIP uploads are checked for unsafe paths, symlinks, excessive entry counts, and expanded size.
- AI analysis is optional. When requested and configured, the backend sends scan findings, graph paths, and analyzer-redacted code evidence to the selected provider. Provider credentials stay in the backend configuration, not the browser.
- Source-derived evidence may contain untrusted text. AI responses are checked against the scan's known finding and evidence references.

## Interpreting Results

A finding is a potential issue within the analyzer's supported rules and coverage, not proof of exploitability. A `PARTIAL` scan means diagnostics or unsupported analysis limited coverage. A scan with zero findings means no enabled rule reported an issue in the analyzed scope; it does **not** prove the project is secure. Review results alongside code review, tests, and runtime security controls.

## Try ThreatFlow

ThreatFlow runs as a self-hosted dashboard with a backend API. For local setup, see the [backend guide](backend/README.md) and [frontend guide](frontend/README.md). The dashboard uses `http://localhost:5173` by default and the API uses `http://localhost:3005`.

For integration details, see the [analyzer output schema](docs/FINAL_OUTPUT_SCHEMA.md), [graph engine guide](graph-engine/README.md), and shared [JSON contracts](contracts/threatflow-contracts/).
