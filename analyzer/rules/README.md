# Internal rule interface

The production pipeline in `analyzer.js` discovers and parses JavaScript,
builds the Program Model, computes taint once, runs the enabled registry
definitions with one shared context, and builds findings in registration
order. The serializer validates schema 2.0 and semantic references before
returning output. The only enabled production rules are `SQL_INJECTION`,
`COMMAND_INJECTION`, and `CODE_EXECUTION`.

`defineRules(definitions)` in `ruleDefinition.js` validates an explicit
list of CommonJS rule definitions. Each definition supplies:

| Field | Meaning |
|---|---|
| `id` | Canonical `type` from the shared rule registry. IDs must be unique in the list. |
| `detectionMethod` | Registry-matching `TAINT`, `PATTERN`, `CONFIGURATION`, or `ADVANCED`. |
| `requires` | Optional list of additional context inputs. Declare `parsedFiles` when reading Babel parse records and `taintResult` when using computed taint paths. TAINT rules must declare `taintResult`. |
| `run(context)` | Synchronous function returning an array of finding candidates. Return an empty array if the rule found nothing. |

The normalized rule exposes `metadata` from the authoritative registry.
`context.programModel` is always provided. The caller prepares any declared
analysis inputs. Rules treat the model, ASTs, and analysis results as read-only
and never execute scanned code.

Rules return candidates for `buildInternalFindings`. Each candidate has
nonempty, redacted evidence. The normalized entry point supplies the canonical
`type` and `detectionMethod`. A taint candidate supplies `sourceId`,
`sinkId`, and an ordered `nodeIds` path from the computed analysis. A
standalone candidate supplies the actual project-relative `file` and positive
`line`. Advanced rules can use either form when evidence supports it. Supply
the finding title, severity, and confidence, and include route or function
IDs only when established. The Finding Builder resolves references, attaches
CWE metadata, deduplicates candidates, and assigns scan-local IDs.

## Runtime registry

`createRuleRegistry(definitions)` in `ruleRegistry.js` registers a fixed list
of explicitly supplied analyzer implementations. It uses `defineRules` to
validate the definitions against the shared metadata catalog. The catalog
includes planned IDs, and a catalog entry alone never registers executable
code. Rule modules must come from trusted analyzer code. The registry never
searches scanned projects for modules.

- `getRule(id)` returns a registered rule or `null`.
- `listRules()` returns the registered rules in registration order.
- `selectRules(enabledIds)` selects registered rules in registration order,
  regardless of the order of IDs supplied. Omit the list to select all
  registered rules or pass an empty list to select none. Unknown and duplicate
  IDs are rejected before any rule runs.
- `execute(context, enabledIds)` runs the selection synchronously and returns
  one flat candidate array, preserving each rule's candidate order. It
  propagates errors from the rule interface. Pass the results to
  `buildInternalFindings` for final finding construction.
- Production supplies batch-building and diagnostic callbacks to the same
  execution method. See [Rule failures and candidate batches](#rule-failures-and-candidate-batches).

## Analysis context

`createAnalysisContext({ programModel, parsedFiles, taintResult })` in
`model/analysisContext.js` exposes existing scan results to rules. The
registry accepts those inputs or an already built context. It supplies the
same read-only context to every selected rule. Supply the records from
`parseDiscoveredFiles` and, when needed, the result of one `analyzeTaint`
call on the original Program Model. The context never parses or runs analysis
itself.

| Field or helper | Result |
|---|---|
| `programModel` | Read-only view with project name, files, routes, functions, variables, sources, sinks, relationships, and diagnostics. Entities retain their existing IDs and locations. |
| `discoveredFiles`, `getFile(path)` | File records, including `PARSED` and `FAILED` statuses. Paths are project-relative and slash-normalized. |
| `parsedFiles`, `getParsedFile(path)` | Successful records as `{ file, ast }`, in parse order. AST nodes carry Babel locations and ranges. Raw source text is outside the context. |
| `getEntity(id)` | Indexed lookup across routes, functions, variables, sources, and sinks. |
| `taintResult`, `getSinkTaint(id)` | Existing sink results with argument-level source IDs, operations, and ordered relationships. |
| `getSinkDetails(id)`, `getVariableValues(id)` | Existing AST-free argument and assignment descriptors. The existing parameterization flag is a heuristic. |
| `getRouteIdsForFlow(sourceId, sinkId)` | Existing route ownership result. An empty list means no association was established. |
| `diagnostics`, `coverage.status` | Existing sanitized file diagnostics and `COMPLETE` or `PARTIAL` file coverage. Executed rule IDs belong to the output step after rules run. |

`parsedFiles: null` and `taintResult: null` mean those inputs were
unavailable. An empty array or `{ sinks: [] }` means the input was supplied
and had no records. The lookup helpers return `null` for unknown or unavailable
records. Failed files retain their status and diagnostics without a rule-facing
AST. Model facts, ASTs and taint results are cloned and frozen once per
context. Rules can traverse ASTs for inspection, and any transformations need
a separate rule-local copy. Treat AST literals as sensitive evidence.

The existing CommonJS resolver exposes supported route-to-handler bindings
through model relationships. Import syntax is available in parsed ASTs.
The analyzer has no reusable import provenance, resolved API identity,
sanitizer model, or general cross-file data-flow analysis to expose. Those
capabilities remain outside this context phase.

The selection is internal. `analyzer.js` explicitly registers and runs the
three baseline definitions in order. It supplies one shared analysis
context, builds findings from the returned candidates, and reports the
executed registry IDs in public 2.0 coverage. Legacy per-rule helpers delegate
to the same detectors for internal callers.

### Rule failures and candidate batches

Returning `[]` completes a rule with no findings. In a production scan, the
registry sends each rule's candidates to the Finding Builder as one batch.
A malformed batch is discarded as a unit. Other rules can continue when the
failed rule or invalid candidate has a verified, parsed project file.

A rule that cannot complete work scoped to a known file can throw
`new RuleIncompleteError(file)` from `ruleErrors.js`. The registry emits
`RULE_INCOMPLETE` or `INVALID_RULE_CANDIDATE` as a file diagnostic and output
coverage is `PARTIAL`. Diagnostics use fixed text and the canonical rule ID.
Exception details and candidate contents are omitted. The shared schema
requires a file for every diagnostic. Unscoped failures, unavailable required
analysis, and critical analyzer errors fail the scan rather than assigning a
failure to an unrelated file. This is exception handling for trusted
analyzer modules. It does not sandbox a rule process.

Taint deduplication uses the rule, source and sink IDs. Standalone rules can
supply an internal one-based `column` from their AST match to distinguish
same-line occurrences. It participates in deduplication and stays out of the
public schema. Without a column, standalone deduplication uses rule, file and
line. Finding IDs follow the accepted candidate order.

## Pattern and configuration rules

Declare `parsedFiles` when a rule needs to inspect AST nodes. Leave
`taintResult` out of `requires` when the decision depends on syntax or
configuration alone. Such rules can run with `taintResult: null` and with
empty source and sink collections. They can use Babel visitors to inspect
declarations, literals, configuration objects and lexical import bindings.
An import binding identifies the written specifier and local name. General
module resolution and API provenance remain outside this phase.

Return a candidate with a parsed project-relative file, the positive line
from the matched AST node, title, severity, confidence, and redacted
evidence. Omit source, sink and path IDs. Include route or function IDs
only when established. The Finding Builder emits null flow, source and sink,
and uses null route with an empty route ID list when no route is known.

Use an explicit test-local registry for synthetic definitions. The examples
in `test/standaloneRules.test.js` match arbitrary fixture markers and are
never imported by the production analyzer.

## Implement, test, and register a rule

1. Use the canonical ID and detection method from the shared catalog.
2. For a taint rule, declare `requires: ['taintResult']`. Inspect the relevant
   argument through `getSinkTaint(id)`, select a verified path for that argument,
   and return its source, sink, and ordered node IDs. Use
   `getRouteIdsForFlow(sourceId, sinkId)` for established route associations.
   Describe the selected path in the evidence.
3. For a standalone pattern or configuration rule, inspect the relevant AST
   and bindings. Return the actual match location and omit flow references.
   For an advanced rule, choose the candidate shape according to the evidence
   available.
4. In a test-local registry, test positive and safe examples, absent evidence,
   partial inputs, and deterministic output. Send candidates through the
   Finding Builder and validate schema 2.0 output. Use synthetic inputs and
   check that diagnostic and evidence strings omit sensitive values.
5. When a production detector is approved, explicitly import its definition
   into `analyzer.js` and add it to the list passed to `createRuleRegistry`.
   Registration order controls execution, including finding order. Verify the
   enabled IDs and validate actual CLI output.

For example, the following is a test-only definition. Its callback emits one
candidate only when the test supplies the expected parsed fixture. It does
not detect a vulnerability.

```js
const syntheticRule = {
  id: 'HARDCODED_CREDENTIALS',
  detectionMethod: 'PATTERN',
  requires: ['parsedFiles'],
  run({ getParsedFile }) {
    const file = getParsedFile('fixture.js');
    const node = file?.ast.program.body[0];
    if (node?.type !== 'VariableDeclaration') {
      return [];
    }
    return [{
      file: file.file,
      line: node.loc.start.line,
      title: 'Synthetic declaration candidate',
      severity: 'LOW',
      confidence: 'LOW',
      evidence: 'A declaration matched the test fixture.'
    }];
  }
};
```

## Phase 2 verification and follow-on requirements

`npm.cmd --prefix analyzer test` passed 174 tests with zero failures or
skips, compared with 147 at the Phase 1 baseline `ecd14ca`. Repeated CLI scans
of the vulnerable, safe, and malformed fixtures passed schema and semantic
validation and matched the Phase 1 examples byte for byte.

The analyzer loads the schema and registry at runtime from
`contracts/threatflow-contracts/`. Tests also use shared fixtures. The pack
remains untracked in this checkout and needs team publication for a clean
checkout to be reproducible. Graph 2.0 and backend migration remain pending
with their owners. Full application integration is unverified.

For Phase 3, strengthen binding and import provenance before expanding source
and sink matching. Model API argument roles and context-specific sanitization,
then extend taint propagation with explicit provenance and bounded analysis.
Preserve partial coverage for unsupported or incomplete work. Keep regression
cases for aliasing, shadowing, safe patterns, and verified path references as
the analysis changes.
