# Phase 8.2 release safety verification

Run `node --test analyzer/test/*.test.js` and
`node analyzer/test/phase8Performance.js` from the repository root.
The release checks generate inert files inside disposable analyzer test
directories and delete those directories. They never run the scanned files.

The parser applies a 2 MiB per-file limit and rejects ASTs above depth 256
or 100,000 nodes before recursive analysis. A bounded descriptor read rejects
oversize or changed file lengths. Both scan modes check canonical inventory
paths and opened-file identity. Rejected files produce diagnostics and
PARTIAL coverage, retaining independent findings. The checks exercise both
an external junction and a junction into an excluded internal directory.
Analyze a stable checkout. These checks are not an OS isolation boundary
against arbitrary concurrent directory replacement or same-length edits.

Redaction matches case-insensitive percent octets for known sensitive
values while preserving case sensitivity in ordinary text. The regression
checks normal CLI JSON, vulnerability context, and selected report context.
Existing privacy tests cover malformed source, credential forms, inert
instructions, fake references, and oversized excerpts. Evidence is omitted
on budget exhaustion rather than emitted as a truncated code fragment.
Redaction remains pattern-based. Unrecognized encodings, arbitrary
transformations, and previously unknown secret values can escape it.

The benchmark uses the five-file Phase 6 mixed project, then adds up to
251 fixed-response Express route files. Every size retains 20 findings.
The mixed seed contains cross-file flows, advanced patterns and standalone
findings. This series increases project size while holding finding count
constant. It does not measure high finding density at larger sizes.

Windows x64, Node v24.13.0. Two warmups and five measured runs per operation.
Scan medians include reads, analysis and validation. They exclude CLI
startup and caller-side serialization. Selection reuses the prepared scan.
The byte counts are UTF-8 JSON sizes, not memory or token measurements.
The measurements were collected with the full test suite active for part
of the run and are not suitable for fine-grained overhead attribution.

| Files | Normal ms | Opt-in ms | Report selection ms | Normal bytes | Opt-in wrapper bytes |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 5 | 43.01 | 42.06 | 1.39 | 19,149 | 88,791 |
| 32 | 135.36 | 139.26 | 0.75 | 34,221 | 103,898 |
| 64 | 204.65 | 195.11 | 0.87 | 52,109 | 121,786 |
| 128 | 359.42 | 379.69 | 0.97 | 88,030 | 157,742 |
| 256 | 671.95 | 688.61 | 1.39 | 160,222 | 229,934 |

The selected reports were 22,038–22,059 bytes. No peak-memory measurement
or downstream LLM evaluation was performed.

At the final checkpoint, the five-file mixed CLI scan took a median of
1,366.81 ms over five runs after two warmups. The timing includes process
startup, analysis, output validation, JSON serialization, and stdout
capture. Every timed run matched the warmup output byte for byte and
reported 20 findings, including 12 flow witnesses.
