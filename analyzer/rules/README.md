# Internal rule interface

The production pipeline in `analyzer.js` discovers and parses JavaScript,
builds the Program Model, computes taint once, runs the enabled registry
definitions with one shared context, and builds findings in registration
order. The serializer validates schema 2.0 and semantic references before
returning output. The production pipeline enables all 20 implemented
vulnerability rules. See the [rule inventory](#phase-67-controlled-verification).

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
| `getSourceDetails(id)` | Read-only HTTP category, property path, provenance, verified registration route IDs, and whether the input depends on middleware. Returns null for an unknown source ID. |
| `getApiProvenance(file, node)`, `getSinkProvenance(id)` | Read-only lexical origin for an indexed expression or sink. Pass a project-relative file and the AST node, including a node from the context's frozen AST copy. |
| `taintResult`, `getSinkTaint(id)` | Existing sink results with argument-level source IDs, operations, and ordered relationships. |
| `getSinkDetails(id)`, `getVariableValues(id)` | AST-free argument and assignment descriptors. A recognized sink also has a signature and selected role inputs. |
| `getBindingDetails(id)`, `getExpressionDetails(file, node)` | Original binding ID, definition kind and location, or a read-only expression descriptor with its location and reaching source/variable IDs. Returns null when no record was established. |
| `getCallDetails(file, node)` | Read-only call-site records with caller and callee IDs where known, location, analysis status and any per-context parameter IDs. Returns null when no site was analyzed. |
| `getRouteIdsForFlow(sourceId, sinkId)` | Existing route ownership result. An empty list means no association was established. |
| `diagnostics`, `coverage.status` | Existing sanitized file diagnostics and `COMPLETE` or `PARTIAL` file coverage. Executed rule IDs belong to the output step after rules run. |

`parsedFiles: null` and `taintResult: null` mean those inputs were
unavailable. An empty array or `{ sinks: [] }` means the input was supplied
and had no records. The lookup helpers return `null` for unknown or unavailable
records. Failed files retain their status and diagnostics without a rule-facing
AST. Model facts, ASTs and taint results are cloned and frozen once per
context. Rules can traverse ASTs for inspection, and any transformations need
a separate rule-local copy. Treat AST literals as sensitive evidence.

### Module and API provenance

Origins distinguish `builtin`, `package`, `local-module`, `local-binding`, and
`unresolved`. Imported origins include the written `specifier`, normalized
`module`, and ordered `memberPath`. An empty member path denotes a module
value. The ESM default binding starts with `default`. Local module origins
include `resolvedFile`. A statically matched local function export supplies
`functionId`; a null ID means no function target was established. An
indexed but unresolved expression includes a reason. A lookup with no
indexed record returns null. Package origins identify the written import
request and do not verify package installation or exports.

Supported inputs include literal CommonJS requires, simple destructuring,
Babel ESM imports, static member access, initializer aliases, and a single
straight-line identifier assignment before use in the same statement block.
Branch-dependent writes, dynamic imports and member keys, mutated bindings,
and chains beyond the alias limit remain unresolved. CommonJS function
exports support direct assignment, object exports and static export
properties. ESM supports direct named or default function exports and local
named export aliases. Re-exports, dynamic export objects, indirect
mutations, and package export maps are outside the supported resolution
scope.

Local resolution checks only successfully parsed, discovered `.js` paths
using project-relative names and bounded `.js` or `index.js` candidates.
It reads no additional files and loads no scanned modules. Supported local
function targets can link routes to handlers and carry bounded call flow.
The
baseline SQL detector still recognizes some synthetic local database stubs.
Their provenance is local, without verified external API identity.

### HTTP source trust

Express request provenance is established from supported route registrations
and direct `use` middleware callbacks on a receiver whose factory comes
from the `express` import. Supported factories are the Express application
factory and `Router`. Callback bindings may be inline, local named, or
statically resolved local imports. The request is the first parameter in
ordinary callbacks and the second in four-argument error middleware. The
request is tracked by lexical binding, independently of parameter spelling.

The analyzer recognizes static fields of query, params, body, headers,
cookies and signed cookies. It also recognizes direct whole-body reads,
literal header names passed to `get` or `header`, and the upload metadata
fields `fieldname`, `originalname`, `mimetype`, `encoding`, and `size` on
`file` and statically indexed `files` entries. Body, cookie and upload data
depend on application middleware or configuration. The analyzer does not
verify that the middleware runs, or treat server-generated file paths and
storage filenames as direct HTTP input.

Supported aliases use a single stable initializer for the request or an
input container. Simple object destructuring records each statically named
input leaf and links it to its own bound variable. Source line and function
ownership identify the read or destructuring occurrence. Separate reads of
the same field keep separate source IDs. Route middleware can carry internal
registration route IDs. Public finding routes still require a supported
route-to-handler relationship. Global middleware receives no invented route.

The baseline retains the name-based `req` heuristic for unbound identifiers
and parameters outside proven handlers. The source details label these
records `legacy-unverified`; ordinary local variables named `req` do not
qualify. This compatibility path provides no evidence of Express identity.
Dynamic keys or header names, rest/default destructuring, callback arrays,
request reassignment, middleware execution order, and propagation through
arbitrary calls are outside the supported model. Environment and configuration
values are not classified as untrusted input by this extractor.

### Sink signatures and argument roles

`extractors/sinkSignatures.js` identifies a bounded set of calls from
import provenance, known factory instances, unshadowed global bindings, and
Express response bindings. The rule context exposes the signature through
`getSinkDetails(id).signature` and its origin through `getSinkProvenance(id)`.
Signatures include the canonical method, invocation form, applicable registry
categories, and roles with zero-based argument indexes and optional property
paths. `getSinkTaint(id).roles` contains taint results for the selected roles.
For supported object arguments, the analyzer traces the identified property
without treating sibling properties as the same input.

| API subset | Tracked roles and conditions |
|---|---|
| `mysql`, `mysql2`, `mysql2/promise` connection/pool factories, `pg` Client/Pool constructors | Instance `query` and MySQL `execute`. Query text is the first argument or the inline `sql` or `text` property. Bound values are separate. A second argument does not establish safety. |
| `node:child_process` | `exec` and `execSync` take a shell command. `spawn`, `spawnSync`, `execFile` and `execFileSync` distinguish the executable, argument array, and inline shell option. The command rule checks the executable and explicit-shell argument flows for `spawn` and `spawnSync`. The `execFile` variants remain extraction-only. |
| Global code execution and `node:vm` | Global `eval` uses the first argument. `Function` calls and constructors use the final argument. `vm.runInContext`, `runInNewContext`, `runInThisContext` and the `Script` constructor expose the code argument. VM recognition is extraction-only. |
| `node:fs`, `node:fs/promises` and `fs.promises` | The supported subset includes `readFile`, `writeFile`, `unlink`, and `rename`. The main `node:fs` API also includes `readFileSync`, `writeFileSync` and `createReadStream`. Rename separates both paths. File content is outside path taint. Future rules must establish containment. |
| Express response | `redirect(url)` and `redirect(literalStatus, url)` identify the destination. `type('html').send(body)` or `type('text/html').send(body)` establishes HTML context. `render(view, locals)` records template-dependent context. Plain `send()` is outside this HTML matcher. |
| Outbound HTTP | Global `fetch`, builtin `http/https` `get/request`, Undici `fetch/request`, and Axios direct, `get/post/request` calls. Inline destination fields are separated from headers and bodies. Future rules must establish the destination policy. |
| MongoDB and Mongoose | `new MongoClient().db().collection()` and `mongoose.model()` receivers, including stable aliases. Supports `find`, `findOne`, `findOneAndUpdate`, `updateOne`, and `deleteOne`. The filter is separate from update data. Filter taint alone does not establish injection. |

The analyzer retains some legacy name-only sink records for baseline compatibility.
Process sinks require verified `child_process` provenance. Remaining legacy records
lack a verified signature. Known unrelated imports do not fall
back to that heuristic. The new sink kinds fit schema 2.0's string-valued
type field. Signature metadata stays internal. Open Redirect, Path
Traversal, SSRF, reflected XSS, and NoSQL Injection are enabled.
Dynamic callees, spread arguments, indirect
factory calls, and option objects with unknown writes or keys are outside the
supported signature variants. Sink extraction establishes a role and origin
within the supported static model. It does not establish exploitability.

### Intraprocedural value flow

Local flow uses Babel lexical bindings and the existing AST. Simple
declarations, writes, and updates are evaluated in statement order. A
separate definition ID records a subsequent write so an earlier tainted
value cannot supply an unrelated later read. Branches of `if`, conditional
and logical expressions join their possible reaching values. A local
overwrite replaces the previous state only where it is evaluated on
every modeled path reaching the use. Nested concatenation and template
operations remain associated with the specific incoming value.

Object and array literals have separate static fields. Simple aliases
share their object state. Ordinary object and array patterns project
the relevant field or index into each target binding. A dynamic property
read can see all modeled fields. A dynamic write may affect any field and
cannot establish a safe overwrite. The key expression alone is not
treated as the returned value. Definition and tracked property IDs use
the existing variable entity shape, and emitted edges keep their existing
schema 2.0 types. AST-free lookup details stay internal.

The analysis does not compute loop fixed points, exception reachability,
or closure invocation order. Unsupported control regions retain possible
earlier values instead of using their writes to prove an overwrite.
Detached function analysis can see accumulated outer definitions; call
effects are not propagated back to callers. Escaped objects, prototype
behavior, array spread index shifts, getters, and rest or default
destructuring remain outside the modeled subset.

### Bounded local calls

The analyzer resolves direct function declarations, stable aliases of
function expressions and arrows, static methods on unescaped object
literals, and supported local CommonJS or ESM function exports. This is
AST-based resolution within the discovered project files. Modules are
never loaded. Simple identifier parameters receive positional arguments
in an isolated context. Local definitions in each expanded context have
separate IDs. Scalar return values and supported field reads flow back to
the corresponding call site. A helper with a single literal return uses a
reusable taint-free summary.

Call details distinguish resolved, constant-summary, unresolved,
unsupported, and bounded sites. Unknown and unsupported callees leave
their return provenance unresolved. They do not implicitly forward an
argument as a verified return value. Asynchronous and generator functions,
default/rest/destructured parameters, reflective calls, arbitrary callbacks,
complex closure effects, dynamic receivers and module initialization order
are outside this subset. Effects on arguments, captured objects or external
state are not propagated back to the caller. Missing flow does not establish
safety.

Recursion stops when a target already appears on the analysis stack.
Expansion is limited to eight active function frames and 128 expanded
call contexts per scan, in deterministic traversal order. Hitting a limit
emits one sanitized `CALL_ANALYSIS_LIMIT` diagnostic per affected file and
makes coverage `PARTIAL`. The analyzer preserves results already established
within the budget.

Parameter entities point to actual parameter declarations. Call-site
details remain internal, and public paths use existing assignment and
data-flow edges. For a cross-function finding, a route is emitted only
when the source belongs to its registered handler and the selected path
records a supported call from that handler and into the sink owner. Schema
2.0 has no dedicated call or return edges. A missing route stays unassigned.

The selection is internal. `analyzer.js` explicitly registers and runs the
three baseline definitions followed by Open Redirect, Path Traversal, SSRF,
XSS, and NoSQL Injection.
It supplies one shared analysis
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

## Context-specific safety

`getExpressionDetails(file, node)` and the argument and role descriptors in
`getSinkDetails(id)` can expose an internal `safety` array. Each fact has a
`kind`, `context`, and `guarantee`. The facts are separate from source and
variable references. Sink-level facts describe the invocation, such as
parameter binding or a direct process argument array. The public v2.0 JSON
continues to use the shared contract fields.

| Context | Recognized evidence | Scope |
| --- | --- | --- |
| SQL bound values | Proven MySQL or PostgreSQL API with literal query text and an explicit values array. Simple MySQL `?` or PostgreSQL `$n` markers must match the supplied values. | Bound values only. Quoted/commented SQL, identifier placeholders, dynamic templates, and ambiguous spreads receive no binding fact. Driver-specific handling of structured values remains outside this check. Legacy fixture stubs can preserve their positional behavior without verified metadata. |
| Process argument array | Proven direct `child_process` invocation with an explicit array and omitted shell options or literal `shell: false`. | Records absence of shell interpretation for the array. Executable selection and argument or option semantics remain separate risks. Dynamic shell options remain unresolved. |
| HTML text | Proven CommonJS or default import of `escape-html`, including supported aliases. | HTML text encoding only. Attributes, script, URLs, and template-specific escaping need separate analysis. |
| Filesystem paths | Proven Node path normalization and a narrowly matched POSIX `relative` guard against a static root with negated parent-prefix and absolute-path checks. | Lexical checks only. Symlinks, filesystem changes, Windows behavior, and archive extraction are outside the guarantee. |
| Redirect and outbound request destinations | Exact equality with a restricted root-relative redirect literal or an HTTPS literal. Global `encodeURIComponent` supplies a separate URL-component encoding fact. | Exact destination on the guarded path. Host approval, DNS, redirects, and private network addresses need additional policy. |
| NoSQL scalar values | Unshadowed `Number`, `String`, and `Boolean` conversions, and branch-local integer or scalar `typeof` checks. | Records scalar type information. Query operators, filter structure, and API-specific accepted values need separate checks. |

Simple assignments and supported helper returns carry facts. A join keeps
only facts shared by the modeled paths that reach it. Overwrites replace
facts, while concatenation and unsupported transformations drop them.
Recognized globals and package entry points assume their standard behavior.
Unknown call returns are exposed internally as `unknownReturn` where modeled;
sanitizer-like names supply no guarantee. Facts never globally clear taint.

The regression cases in `test/safetyFacts.test.js` record the intentional
changes in production behavior. Explicit-shell `spawn` argument flows used
to be extracted without a finding because the command rule checked only the
executable. They now produce a finding through the argument role. Recognized
string conversion and HTML encoding used to be opaque call returns. Their
modeled input flow now reaches a supported dynamic-code sink, where those
operations supply no code safety guarantee. SQL still reports dynamic query
text when values are passed separately, and verified binding now requires
the documented literal-template form.

## Taint path verification and bounds

The analyzer computes taint once and shares the read-only result across the
enabled rules. The tracer starts from the binding and source references
recorded for each relevant sink role. It follows existing data-flow edges
back to modeled sources and returns ordered paths. Context and assignment
separation originate in the local flow model. Role-level safety and opaque
return information accompany those paths without removing taint.

The tracer uses deterministic depth-first traversal with a path-local cycle
check. It admits up to 128 relationship edges per witness, 4,096 exploration
steps per sink across its roles, and 200,000 steps per scan. A step counts a
sink input edge or an inspected incoming edge. Existing verified witnesses
remain available when a limit is reached. The analyzer uses the existing
`RULE_INCOMPLETE` diagnostic for affected files. It also reports that
diagnostic when an opaque return reaches a modeled security-sensitive
argument of a database, process, or dynamic-code sink. These conditions make
coverage `PARTIAL`. Local function recursion and expansion retain their
separate `CALL_ANALYSIS_LIMIT` diagnostic.

This bounds path exploration. File parsing, graph construction, and
serialization still scale with the scanned input and model size. The local
flow model makes a bounded optional pass through loop bodies rather than
computing a fixed point. Dynamic dispatch, unmodeled side effects, and
runtime module behavior can leave flows unresolved.

## Phase 3.9 verification

Run `node --test analyzer/test/phase3Verification.test.js` to repeat the
15 labeled scans. The test declares each case and its expected outcome, writes
the snippets inside the analyzer test directory, scans them as text, and checks
schema and reference validity. The fixtures use Express, MySQL, and Node
imports without installing or loading them.

| Rule | True positive | False positive | True negative | False negative | Unsupported |
| --- | ---: | ---: | ---: | ---: | ---: |
| SQL injection | 2 | 0 | 2 | 1 | 0 |
| Command injection | 2 | 1 | 1 | 0 | 1 |
| Dangerous code execution | 2 | 0 | 2 | 0 | 1 |

The Phase 3 baseline gave pooled precision and recall of 6/7 each. The legacy
`exec` lookalike is the false positive. A whole untrusted SQL query lacks the
string-construction operations required by the current SQL rule, which makes
it the false negative. Dynamic shell options and opaque evaluation inputs
are labeled unsupported and remain visible separately from the binary totals.
Both report partial coverage. A locally shadowed `Function` is excluded
from the dynamic-code fallback.

### Phase 4.0 baseline corrections

The same labeled snippets now give 7 true positives, 6 true negatives,
zero false positives or false negatives, and 2 unsupported cases. Command
findings require verified Node process API provenance. A supported
database statement role can produce a finding from a verified taint
path without a concatenation or template operation. Bound values are
still separate. Legacy database records retain the construction check.

The bundled controller, safe, and sink fixtures use static Node process
imports in place of local stubs or unbound names. Their command detection,
argument flow, and safe-case assertions remain covered. The committed
Phase 1 examples are historical snapshots. Adding verified imports to
the current fixtures can change the serialized entity inventory.

The controlled timing run used Node 24.13.0 on Windows. Each measurement
included parsing, model building, and taint tracing, with three warmups and
the median of seven measured runs. The size series used one in-memory file
per function, each with a request source, an assignment chain, a process
sink, and an evaluation sink. The deep series used 130 assignments after
the source binding. The cycle probe added a single back edge to a two-binding
model. Recursive and deep probes exercised the documented analysis bounds.
These measurements describe the controlled workloads only.

| Workload | Files | Bytes | Edges | Median ms | Outcome |
| --- | ---: | ---: | ---: | ---: | --- |
| Size series | 1 | 99 | 7 | 5.52 | Complete |
| Size series | 8 | 792 | 56 | 25.69 | Complete |
| Size series | 32 | 3,190 | 224 | 75.36 | Complete |
| Deep chain | 1 | 2,029 | 132 | 53.27 | Path limit |
| Recursive call | 1 | 56 | 1 | 2.14 | Call limit |
| Cycle | 1 | 44 | 4 | 1.58 | Complete |

## Phase 4 rule implementation reference

Prefer verified source and sink provenance for new rules. Use
`getSourceDetails` for request trust and ownership, `getSinkDetails` for
signatures and safety facts, and `getSinkTaint(id).roles` for verified
ordered witnesses. The same HTTP source inventory and bounded binding,
object, and local-call flow described above apply to each rule. Consult
`contracts/threatflow-contracts/rule-registry.json` for rule metadata.

| Upcoming rule | Verified sink input | Safety and remaining rule policy | Initial positive and negative tests |
| --- | --- | --- | --- |
| Open Redirect | Express response `redirect`, argument 0 or argument 1 after a literal status | An exact root-relative literal on the guarded branch is useful evidence. A URL-component fact alone does not establish destination safety. Define the allowed destination policy. Dynamic status overloads and indirect response wrappers need more analysis. | Request destination through an alias versus fixed local destination and a separate unrelated redirect method. |
| Path Traversal | Supported Node filesystem calls, argument 0 and argument 1 for rename | Lexical POSIX containment applies only to the matched branch. Normalization alone does not prove containment. Symlinks, filesystem state, and Windows path policy remain out of scope. | Tainted path after helper return versus constant path, contained branch, and tainted file content. Test rename endpoints separately. |
| SSRF | Supported fetch, Node HTTP(S), Undici, and Axios destination arguments or inline destination properties | An exact HTTPS value gives identity on that branch. Establish policy for allowed destinations and separate it from scheme-only validation. DNS, redirect behavior, and private address checks are unresolved. | Tainted outbound destination versus trusted constant and tainted body or headers with a fixed destination. |
| XSS | Express `type('html').send` body at argument 0, and template-dependent `render` locals at argument 1 | Proven HTML text encoding can protect a supported text context. Ordinary `send`, template escaping policy, attributes, scripts, and URLs need their own context analysis. | Tainted explicit HTML versus matching HTML text encoding, unrelated `send`, and encoding for a different context. |
| NoSQL Injection | MongoDB and Mongoose filter at argument 0 on supported instance methods | Separate filter structure from a value in a known field. Scalar conversion and branch-local type checks describe the value; operator structure and API-specific casting need policy. Dynamic filters and indirect receivers remain limited. | Request-controlled filter structure versus a fixed filter containing a validated scalar and taint confined to a separate update document. |

### Open Redirect production rule

The shared `OPEN_REDIRECT` entry specifies `CWE-601`, strategy `TAINT`,
and target `MANDATORY`. Its status remains `PLANNED` and it supplies no
severity. Schema 2.0 requires a severity on each finding. The approved
analyzer-local `MEDIUM` override lives in `ruleMetadata.js` and applies
only when the shared entry omits severity. A valid shared severity takes
precedence. An invalid shared severity fails metadata validation. The
team still needs to publish the authoritative severity and reconcile the
registry status with runtime enablement.

The static fixtures `test/fixtures/open-redirect-vulnerable` and
`test/fixtures/open-redirect-safe` exercise the underlying evidence.
The redirect role identifies argument 0 in the single-argument form
and argument 1 after a numeric literal status. Directly registered
Express handlers and stable response aliases provide ownership.
The rule suppresses tainted destinations only when the existing flow facts
verify an exact root-relative literal on every modeled path reaching the
sink. Prefix checks, URL-component encoding, and validation in a separate
branch do not qualify. Dynamic overloads, indirect response wrappers, and
general URL allowlist expressions remain outside the supported scope.

### Path Traversal production rule

The shared `PATH_TRAVERSAL` entry specifies `CWE-22`, strategy `TAINT`,
and target `MANDATORY`. It still says `PLANNED` and omits severity.
The approved analyzer-local `HIGH` fallback lives in `ruleMetadata.js`.
A valid shared severity takes precedence. An invalid explicit severity
fails validation. Publishing the authoritative severity and updating
registry status remain team coordination items.

The rule consumes argument 0 of verified Node filesystem calls listed
above and adds argument 1 for `rename`. It also checks argument 0 of
proven Express `sendFile` and `download` calls and the `root` property
in supported inline options objects. File content, download labels,
callbacks, and other options are outside the path roles. See the
[Express response API](https://expressjs.com/en/4x/api/response/) for
the file-response signatures.

Fixed paths and selections among fixed paths have no modeled path taint.
For Node filesystem calls, the rule accepts a narrow guard on the same
resolved path. The guard checks a POSIX relative path against a fixed
root, rejects parent prefixes and absolute relative results, and requires
the supported `process.platform === 'linux'` condition. The fact must
hold at the sink. A prefix test, normalization, or a fixed Express root
by itself supplies no exemption. This bounds lexical traversal only.
Symlinks, mounts, authorization within a root, runtime filesystem state,
unresolved wrappers, Windows path interpretation, and computed or
non-inline Express root options remain outside the verified scope.

### SSRF production rule

The shared `SSRF` entry specifies `CWE-918`, strategy `TAINT`, and
target `MANDATORY`. Its status is `PLANNED` and it omits severity.
The approved analyzer-local `HIGH` fallback applies only when the entry
omits severity. Valid registry values take precedence. The team still
needs to publish the authoritative severity and update registry status.

- Unshadowed global `fetch` and supported Undici `fetch` or `request`
  trace argument 0. A supported `URL` constructor preserves provenance
  from its URL and base inputs. Parsing supplies no destination guarantee.
- Node `http` and `https` `get` or `request` trace a URL argument and
  the modeled `href`, `hostname`, `host`, `port`, `path`, `protocol`,
  and `socketPath` options.
- Axios direct calls, `request`, `get`, and `post` track their supported
  URL slots and the `url`, `baseURL`, and `socketPath` properties in
  supported configuration positions. Aliases of modeled objects preserve
  separate destination properties. Body, header, and query-parameter
  fields are outside the destination roles.

Fixed URLs and choices among fixed URLs carry no destination taint.
Prefix checks, parsing, and HTTPS equality evidence do not establish
network safety. The rule conservatively reports tainted destination
options when option precedence or request-target semantics remain
uncertain. Dynamic clients, complex option spreads and mutations,
redirect chains, DNS, proxies, and runtime network policy are outside
the verified scope. Known opaque returns affecting modeled destination
roles can produce `PARTIAL` coverage.

### Reflected XSS production rule

The shared `XSS` entry specifies `CWE-79`, strategy `TAINT`, and target
`MANDATORY`. Its status is `PLANNED` and it omits severity. The approved
analyzer-local `MEDIUM` fallback applies only to the missing XSS severity.
Valid registry values take precedence. Publishing severity and updating
registry status remain team coordination items.

The rule checks argument 0 of a proven Express response chain
`response.type('html').send(body)` or `response.type('text/html').send(body)`,
including literal MIME parameters. It retains taint through supported
expressions and local calls. Fixed HTML has no input taint. A verified
`escape-html` result can supply the complete body or be the sole
interpolation in a bare `p`, `div`, `span`, `strong`, or `em` element.
Other compositions lose the text-only guarantee. Attribute, URL, and
script contexts cannot reuse it. Opaque sanitizer-like returns feeding
the modeled body produce an incomplete-analysis diagnostic.

JSON responses, explicit plain-text responses, and unproven response
objects are outside the HTML matcher. A bare `send` and separately set
headers lack the required chain evidence. `render` remains extraction-only
because its template context and escaping policy are unknown. Stored
and DOM-based XSS, framework-specific escaping, and browser parsing
outside these text patterns remain unverified.

### NoSQL Injection production rule

The shared `NOSQL_INJECTION` entry specifies `CWE-943`, strategy `TAINT`,
and target `MANDATORY`. It omits severity and still lists the status as
`PLANNED`. The approved analyzer-local `HIGH` fallback applies only when
this entry omits severity. A valid registry severity takes precedence.
Publication and registry status reconciliation remain team coordination items.

The rule checks argument 0 of `find`, `findOne`, `findOneAndUpdate`,
`updateOne`, and `deleteOne` on supported MongoDB collection and Mongoose
model receivers. Projection, update payloads, and options stay outside
the filter role. Filter-specific evidence follows direct request values,
modeled properties, tainted computed keys, and supported local calls.
Computed-key provenance stays separate from ordinary object reads.

A fixed filter rebuilt from verified scalar values is accepted in
ordinary data positions. Supported evidence includes branch-local
`typeof` checks, integer validation, and proven primitive conversion.
Computed keys, unknown structure, and tainted values under modeled
interpreted keys such as `$where`, `$regex`, and `$expr` retain their
filter evidence even with scalar conversion. The analysis does not
interpret arbitrary query-schema validators, Mongoose casting or
sanitizer settings, runtime serialization, or all MongoDB operators.
Opaque returns reaching a supported filter role can produce partial
coverage. Update-document analysis and Mass Assignment remain separate.

## Phase 4 mixed integration verification

Run `node --test analyzer/test/phase4Integration.test.js analyzer/test/productionRules.test.js`
from the repository root. The integration test executes the analyzer CLI
twice per fixture and compares both runs. It checks schema 2.0, semantic
references, ordered witnesses, registry-backed metadata, and exact counts.
The production instrumentation test checks that all eight rules share one
registry execution, context, and taint computation.

`analyzer/test/fixtures/phase4-expectations.json` was authored by reading
the fixture source before running the analyzer. Each finding row records
the rule ID, source expression, source file, sink file, sink line, route,
and witness expectation. `direct` means no intermediate node, `local`
requires a same-file intermediate, and a file name requires an intermediate
from that helper module. The manifest contains expectations and is separate
from analyzer output.

| Static fixture | Expected coverage and findings |
| --- | --- |
| `phase4-mixed-vulnerable` | Complete. Eight findings across two registered controller routes, including one source shared by SQL and SSRF and three helper-module witnesses. |
| `phase4-mixed-safe` | Complete. Zero findings for the tested fixed paths and destinations, bound SQL values, direct process arguments, fixed code, encoded HTML text, and fixed filter shapes with verified scalars. |
| `phase4-mixed-partial` | Partial. Two findings retained on valid routes and one parse diagnostic for `broken.js`. |
| `phase4-cross-rule` | Complete. HTML encoding protects HTML text while its taint still reaches code evaluation. Two independent findings share a source line, and converging redirect paths yield one finding. |

These fixtures verify the supported static patterns. The rule-specific
limitations above still apply. Fixture dependencies are never loaded,
and the fixtures contain no runnable test harness or real credentials.

## Phase 4 controlled accuracy and timing

Run `node --test analyzer/test/phase4Accuracy.test.js` to replay the
independently labeled [88-case dataset](../test/fixtures/phase4-accuracy.js).
The test prints a JSON diagnostic per case with its label, rationale,
observed target-rule detection, unrelated rule IDs, coverage, and
classification. The unit of measurement is the case. Multiple findings
for one target rule count as one detection. An unrelated finding is never
credited to the target rule. A negative response under partial coverage
does not count as a true negative. Manually marked unsupported scenarios
remain outside the binary denominators regardless of reported coverage.

The 80 supported cases yielded 40 TP, 40 TN, 0 FP, and 0 FN. Each of the
eight rules yielded 5 TP, 5 TN, 0 FP, and 0 FN, so per-rule and pooled
precision, recall, and F1 were all 100% on these fixtures. Eight cases
(9.1%) were unsupported or inconclusive. Their reasons include opaque
returns, unknown shell options, dynamic redirect overloads, runtime
symlinks and DNS, unknown template escaping, and unresolved database
provenance. These scores describe the controlled dataset only.

The original 15-case subset is replayed separately by
`test/phase3Verification.test.js`. It currently yields 7 TP, 6 TN, 0 FP,
0 FN, and 2 unsupported. Its Phase 3 figures were 6 TP, 5 TN, 1 FP, 1 FN,
and 2 unsupported. The two corrected cases use the original labels.

Run `node analyzer/test/phase4Performance.js` for in-process timing with
three warmups and the median of seven measurements per workload. The
core includes parsing, model building, and taint tracing. The second
measurement includes eight-rule dispatch with the same computed taint
and excludes filesystem traversal and serialization. The scenarios
replay the Phase 3 workload shapes with verified process imports added.
The input and timing scope differ from the historical run.

| Workload (Windows x64, Node 24.13.0) | Files | Bytes | Core ms | With rules ms | Outcome |
| --- | ---: | ---: | ---: | ---: | --- |
| Size series | 1 | 140 | 1.69 | 2.11 | Complete |
| Size series | 8 | 1,120 | 7.08 | 9.80 | Complete |
| Size series | 32 | 4,502 | 19.50 | 28.35 | Complete |
| Deep chain | 1 | 2,070 | 20.38 | 23.69 | `RULE_INCOMPLETE` |
| Recursion | 1 | 97 | 0.97 | 1.18 | `CALL_ANALYSIS_LIMIT` |
| Cycle | 1 | 85 | 0.50 | 0.72 | Complete |

## Phase 4 handover

The production pipeline parses discovered JavaScript, builds the shared
Program Model, computes bounded taint once, and runs eight rules through
one read-only context. The Finding Builder deduplicates by rule, source,
and sink. Serialization validates schema 2.0 and semantic references.

| Enabled rule | CWE | Output severity for the tested cases | Supported sink scope |
| --- | --- | --- | --- |
| `SQL_INJECTION` | CWE-89 | HIGH | Verified MySQL and PostgreSQL statement roles. Bound values stay separate. |
| `COMMAND_INJECTION` | CWE-78 | HIGH | Verified Node shell commands, executables, and explicit-shell spawn arrays. |
| `CODE_EXECUTION` | CWE-95 | HIGH | Unshadowed `eval` and the final body argument to `Function`. |
| `OPEN_REDIRECT` | CWE-601 | MEDIUM | Verified Express response destination with optional literal status. |
| `PATH_TRAVERSAL` | CWE-22 | HIGH | Supported Node file paths and Express file-response paths or inline roots. |
| `SSRF` | CWE-918 | HIGH | Supported outbound URL and destination option roles. |
| `XSS` | CWE-79 | MEDIUM | Explicit Express HTML body in the tested reflected-output patterns. |
| `NOSQL_INJECTION` | CWE-943 | HIGH | Supported MongoDB and Mongoose filter structure and interpreted inputs. |

All eight rules use `TAINT`. The five additions use the individually
approved local severity fallbacks because their shared registry entries
omit severity. Valid shared values take precedence. Those entries still
say `PLANNED`; runtime enablement is reported by `coverage.enabledRuleIds`.

The generated files in [the example directory](../contracts/examples/) are
`phase4-mixed-vulnerable.json`, `phase4-mixed-safe.json`,
`phase4-mixed-partial.json`, and `phase4-cross-rule.json`. They are actual
CLI output. Run `node analyzer/scanner.js analyzer/test/fixtures/<fixture>`
from the repository root to regenerate each file using its corresponding
fixture directory. Historical examples remain available.

- **Jayant, backend and AI.** Consume the schema 2.0 finding IDs, registry
  types and CWE IDs, evidence, sink locations, route IDs, and ordered flow.
  IDs are deterministic for equivalent inputs and scan settings. Source
  edits can change IDs. Pass coverage and diagnostics through to reports.
  AI explanations should describe the observed paths, relevant supported
  validation, and gaps in static analysis without inferring exploitability
  or revealing unrelated source text.
- **Ravish, graph engine.** Use the Phase 4 generated analyzer files as graph
  input. Join source and sink IDs through ordered flow nodes and existing
  relationship edges. Resolve function ownership from entities, and use
  the finding's route IDs where established. A route may contain several
  findings, a source may reach several sinks, and unrelated findings may
  share a line. Retain valid findings in partial scans. The current graph
  engine still gates analyzer input at schema 1.0.
- **Frontend.** Display types, severity, confidence, and evidence from the
  payload. Show complete or partial modeled coverage and diagnostics.
  Zero findings means the enabled rules emitted zero findings in the
  modeled scope. Advertise only the eight enabled categories.

Backend, graph, and frontend integration have not been verified together.
The shared pack is still untracked and required at runtime for the schema
and rule registry. A fresh checkout needs that pack supplied separately.

## Phase 5 implementation reference

The seven entries below are mandatory and planned in the shared registry.
It omits their severities. The approved analyzer-local fallbacks are listed
below and validated against the schema 2.0 severity enum. A valid shared
severity takes precedence. An invalid explicit value fails metadata
validation. A missing value for a rule with no approved fallback requires
an explicit severity decision. Hardcoded Credentials, Weak Cryptography,
Insecure Cookie Configuration, Insecure JWT Verification, and Information
Exposure Through Errors, Insecure Randomness, and Disabled TLS Certificate
Verification are enabled. The analyzer now runs 15 production rules.

Rules can reuse parsed Babel ASTs, lexical bindings, API
provenance, and the common registration interface. Standalone findings
should provide a parsed file, line, title, evidence, severity and
confidence, with null source, sink and flow. The builder validates optional
internal function ownership. Schema 2.0 does not expose a standalone
finding function ID. For multiple detections on one source line, include the
one-based candidate column so the builder can distinguish their locations.

| Registry ID and metadata | Local fallback | Recognition and test boundaries |
| --- | --- | --- |
| `HARDCODED_CREDENTIALS` · CWE-798 · PATTERN | HIGH | Tie a direct literal assignment or verified credential option to credential use. Test an inert synthetic literal against environment references and known placeholders. Redact literal values in evidence. Names alone can match fixtures or unrelated configuration. |
| `WEAK_CRYPTOGRAPHY` · CWE-327 · PATTERN | MEDIUM | Resolve the Node crypto API and a literal algorithm in a security-sensitive call. Test weak and modern algorithms plus an unrelated lookalike. Non-security checksums require separate context. |
| `INSECURE_COOKIE_CONFIGURATION` · CWE-614/CWE-1004 · CONFIGURATION | MEDIUM | Resolve Express response ownership and explicit cookie options. Test an insecure sensitive cookie and a hardened one, with preferences and unknown options as separate cases. Scope flag requirements to the cookie's purpose. |
| `INSECURE_JWT_VERIFICATION` · CWE-347 · PATTERN | HIGH | Resolve the JWT package and establish whether decoded data is relied on for trust without verified integrity. Test trusted decode-only use separately from an unsafe trust decision and supported verification. Library option and algorithm semantics need bounded recognition. |
| `ERROR_INFORMATION_EXPOSURE` · CWE-209 · PATTERN | MEDIUM | Connect an identifiable error object or stack field to a supported response. Test raw client-visible error details against generic responses and server-only logging. Unrelated objects with a `message` field need distinct handling. |
| `INSECURE_RANDOMNESS` · CWE-338 · PATTERN | MEDIUM | Require evidence that unshadowed `Math.random` supplies a security-sensitive value. Test token generation against vetted randomness and non-security sampling. Variable names alone provide weak evidence. |
| `DISABLED_TLS_VERIFICATION` · CWE-295 · CONFIGURATION | HIGH | Resolve supported TLS or HTTPS configuration and an explicit setting disabling verification. Test verified enabled and disabled configurations plus unrelated objects. Unknown agent options and runtime configuration remain separate. |

### Hardcoded Credentials and safe evidence

`HARDCODED_CREDENTIALS` runs as a standalone CWE-798 `PATTERN` rule.
The shared registry omits severity and still lists its status as
`PLANNED`. The approved analyzer-local `HIGH` fallback applies when
severity is absent. A valid shared severity takes precedence.

The shared static literal pass recognizes exact credential names on
declarations, object properties, and simple assignments, including the
right side of `||` or `??` in the credential slot. Ambiguous names such
as `token` require an additional value signal or verified credential use.
The rule also recognizes literal key inputs to proven
`jsonwebtoken.sign` and `jsonwebtoken.verify` calls, including stable
local variables used directly in that role. Supported MongoDB,
PostgreSQL, MySQL, Redis, and AMQP URI schemes contribute a candidate
when a password is embedded. Complete private-key blocks can also
contribute a candidate. Explicit public PEM material, empty values,
documented placeholder strings, environment references, and opaque
secret-provider returns supply no literal finding. Dynamic references
are outside this literal rule's assurance.

Collecting the redaction corpus and potential sites in one pass keeps
the material available for sanitizing any entity that repeats a secret.
The rule receives only location and redacted evidence. The serializer removes recognized values from
display strings using `[REDACTED]` and relabels affected file paths
consistently across locations and diagnostics. JSON, verbose CLI diagnostics,
and the public parse-error file list use that projection. Fatal CLI messages
omit raw filesystem paths and unexpected error details.

Trusted rules can use `context.redactEvidence(text)` when preparing evidence.
Prefer describing the credential kind and source location without copying the
literal into a candidate. The AST, provenance, and internal model can still
contain raw values and must stay inside the analyzer. Publish only validated
output for downstream AI or integration examples. Redaction occurs after
detection, preserves relationships, and leaves IDs based on scan order and
locations. The mechanism covers a bounded set of static literal forms.
Short values are masked when delimited from identifier characters. Dynamic
secrets, malformed-file contents, arbitrary encodings and transformations,
and unnamed formats can evade recognition. Parser diagnostics omit source
excerpts.

### Weak Cryptography production rule

`WEAK_CRYPTOGRAPHY` uses registry strategy `PATTERN`, CWE-327, and target
`MANDATORY`. The shared entry remains `PLANNED` and omits severity. The
approved local `MEDIUM` fallback applies only when the entry omits severity.

The rule resolves builtin `crypto` or `node:crypto` provenance and reads
the algorithm at argument 0. It supports literals, static templates, and
chains of up to 16 stable local `const` aliases. It does not read keys,
payloads, or output encodings as algorithm selectors. See the
[Node crypto API](https://nodejs.org/api/crypto.html).

| API | Classified selection and rationale |
| --- | --- |
| `createHash`, `hash` | MD5 and SHA-1 on a narrowly identified credential input. Plain fast hashing of credentials supplies no password-specific work factor. These digests also lack adequate collision resistance for security use. The context signal is an exact password-like input name in a supported call or update, so ordinary checksums remain outside scope. |
| `createHmac` | HMAC-MD5 is a legacy choice discouraged for new protocols. This does not equate HMAC-MD5 with unkeyed MD5 collision attacks. |
| `createSign` | MD5 and SHA-1, including the supported RSA digest aliases, are weak choices for signature generation. Legacy verification is outside this rule. |
| `createCipheriv` | Supported DES aliases select a withdrawn cipher with a small key space. TDEA aliases select encryption that NIST disallows for applying new protection. RC4 aliases select an obsolete stream cipher with documented statistical weaknesses. Legacy decryption is outside the detector. |

References include [RFC 6151](https://www.rfc-editor.org/rfc/rfc6151.html),
the [NIST SHA-1 policy](https://csrc.nist.gov/Projects/Hash-Functions/NIST-Policy-on-Hash-Functions),
the [NIST TDEA withdrawal notice](https://csrc.nist.gov/News/2023/nist-to-withdraw-sp-800-67-rev-2),
and [RFC 7465](https://www.rfc-editor.org/rfc/rfc7465.html).

Findings are standalone and report a verified API and classified algorithm
with no key material. The redactor also masks direct or stable-variable
literal keys in supported cipher and HMAC key arguments if copied into public
entity displays. Dynamic choices, external crypto libraries, configuration
object selectors, higher-order hash wrappers, key lifecycle, and runtime
algorithm availability remain outside scope. A modern algorithm selection
supplies no finding under this rule and does not establish password storage
or overall cryptographic safety.

### Insecure Cookie Configuration production rule

The registry defines `INSECURE_COOKIE_CONFIGURATION`, CWE-614 and CWE-1004,
strategy `CONFIGURATION`, and target `MANDATORY`. The shared status remains
`PLANNED` and the entry omits severity. The approved local `MEDIUM` fallback
applies only when severity is absent.

The matcher checks argument 2 of `response.cookie(name, value, options)`
on a verified Express response. It restricts names to documented session
and authentication forms such as `sid`, `connect.sid`, `sessionId`,
`authToken`, `accessToken`, and `refreshToken`, including the corresponding
separator variants. A verified `express-session` factory uses the nested
`cookie` object in argument 0. Inline objects and single-use constant
alias chains are supported. Unknown keys, property mutations, option
spreads, and opaque configuration calls stay unresolved.

For supported authentication cookies set through Express, omitted Secure
and HttpOnly flags are off. For `express-session`, omitted Secure is off
and omitted HttpOnly is on. Explicit false values and documented insecure
defaults can produce one finding per configuration site, with all known
flag issues in one evidence message. SameSite=None qualifies the Secure
issue only when Secure is known off. The rule supplies no SameSite-only
finding. `secure: 'auto'` and environment-dependent values remain
unresolved. The rule does not verify HTTP exposure, HTTPS termination,
proxy trust, cookie purpose outside the supported name set, or browser
acceptance. See the [Express response reference](https://expressjs.com/en/4x/api/response/#res.cookie)
and [express-session cookie options](https://expressjs.com/en/resources/middleware/session/#cookie).

Findings have null source, sink, and flow. Known cookie values and literal
session secrets, including supported secret arrays, go to the same output
redactor used for credentials. Finding evidence describes flags and API
context without copying the cookie value or secret.

### Insecure JWT Verification production rule

The registry defines `INSECURE_JWT_VERIFICATION`, CWE-347, strategy
`PATTERN`, and target `MANDATORY`. The shared entry still says `PLANNED`
and omits severity. Its approved local `HIGH` fallback applies only when
the shared entry omits severity.

The rule resolves imports and supported aliases of `jsonwebtoken.decode`
and `jsonwebtoken.verify`. It recognizes an immutable decoded result
assigned to a supported identity field on a verified Express request, or
a decoded role or authorization field directly gating a call to the
registered handler's continuation. This bounded analysis follows local
constant aliases and static claim properties in the same handler.
Informational decoding, signing, and direct use of verified claims do not
produce findings in these patterns.

For `verify(token, key, options)`, the rule requires a statically null
or explicitly unbound undefined key and an explicit `none` entry in a
resolved algorithms array. Inline configuration or single-use immutable
option aliases are supported. This follows the documented unsigned-token
opt-in in [jsonwebtoken's v9 migration notes](https://github.com/auth0/node-jsonwebtoken/wiki/Migration-Notes:-v8-to-v9).
An omitted algorithms array or a dynamic key by itself supplies no finding.

Findings describe local API or claim use and leave source, sink, and flow
null. Literal tokens passed to supported decode and verify APIs, including
supported constant aliases, feed the shared redactor. Signing secrets and
key blocks use the existing credential redaction path. The matcher does
not establish verification that may happen elsewhere, issuer or audience
policy, key suitability, algorithm confusion, package version, or
deployment exploitability. Other JWT libraries and opaque authorization
helpers are outside scope.

### Information Exposure Through Errors production rule

The registry defines `ERROR_INFORMATION_EXPOSURE`, CWE-209, strategy
`PATTERN`, and target `MANDATORY`. Its entry still says `PLANNED` and
omits severity. The approved local `MEDIUM` fallback applies only when
the shared entry omits severity.

The detector recognizes lexical catch parameters and the error parameter
of verified four-argument Express error middleware. It checks argument 0
of a proven response `json` or `send` call, including a directly chained
literal `status`. It follows supported local aliases, one preceding
assignment in the same block, explicit object and array fields,
interpolations, and conditional body alternatives. The supported field
names include stack, message, SQL details, and selected system metadata.
Findings identify the field names and response API without quoting values or
implying that every runtime error message contains secrets.

Server logging and generic or explicitly constructed public messages fall
outside the matcher. Sending a raw error object supplies no finding by
itself because its enumerable properties or custom serializer are unknown.
The detector skips the consequent of a direct, unshadowed
`process.env.NODE_ENV === 'development'` check within the same function.
This scoped exception does not validate deployment configuration. See the
[Express error-handling guide](https://expressjs.com/en/guide/error-handling/).

Findings are standalone. Catch parameters and middleware errors never
become synthetic HTTP sources. Supported literal throw messages and
literal arguments to unshadowed built-in Error constructors are added to
the public-output redactor. Opaque serializers, arbitrary helper calls,
computed field names, alternate logging or response frameworks, and
unmodeled runtime errors remain outside scope.

### Insecure Randomness production rule

The registry defines `INSECURE_RANDOMNESS`, CWE-338, strategy `PATTERN`,
and target `MANDATORY`. Its entry still says `PLANNED` and omits severity.
The approved local `MEDIUM` fallback applies only when severity is absent.

The rule traces direct calls to unshadowed global `Math.random` into
verified Express authentication or session cookie values, selected JSON
fields on recognized login, reset, and verification routes,
`jsonwebtoken.sign` key argument 1, or Node `createCipheriv` IV argument 2.
The route and field must both match the supported JSON pattern. A
token-like name in an animation or ordinary response supplies no finding.
Supported cryptographic generators are outside the rule's weak source set.
See [ECMAScript Math.random](https://tc39.es/ecma262/multipage/numbers-and-dates.html#sec-math.random)
and the [Node crypto API](https://nodejs.org/api/crypto.html).

Tracing follows supported lexical aliases, one preceding same-block
assignment, selected arithmetic and string operations, static properties,
and direct simple helper calls, including local imports. Each candidate
input has a 512-visit budget, a depth limit of 24, and at most four helper
frames. Cycles, dynamic generators, opaque functions, unmodeled
transformations, and context outside the supported APIs remain unresolved.
The rule reports an observed use site without copies of generated values,
source IDs, sink IDs, or taint paths. It does not measure entropy, assess
token lifetime or length, or establish mode-specific nonce requirements.

### Disabled TLS Certificate Verification production rule

The shared registry defines `DISABLED_TLS_VERIFICATION`, CWE-295,
strategy `CONFIGURATION`, and target `MANDATORY`. Its entry still says
`PLANNED` and omits severity. The approved local `HIGH` fallback applies
only when the shared entry omits severity.

| Verified configuration | Supported form |
| --- | --- |
| Node HTTPS request or get | Options-first or a static HTTPS URL followed by options. |
| Node TLS connect | Options-first or a literal port and optional literal host followed by options. |
| Node HTTPS Agent | Constructor options. A supported agent linked to a Node HTTPS `agent` or Axios `httpsAgent` property adds context to the constructor finding. |
| Node process environment | Simple assignment of the string `'0'` to the known environment key on the global or a verified Node process object. |

The options matcher requires explicit Boolean false for
`rejectUnauthorized`. It supports static literals and single-use constant
option or agent aliases. Axios direct calls and supported `get`, `post`,
`request`, and `create` configurations can supply the linked agent.
Unknown options, client wrappers, mutations, and computed or spread
configuration objects fall outside the verified scope.

The rule excludes server-side TLS, plain HTTP, custom certificate
authorities, unknown callbacks and options, and omitted or explicitly
enabled verification. A recognized development guard adds context
without suppressing the finding. Findings are standalone, one per
configuration site, with no public source, sink, or flow. Supported
literal TLS material is passed to the shared redactor and omitted from
evidence. Runtime TLS behavior and deployment remain unverified.
See [Node TLS](https://nodejs.org/api/tls.html#tlsconnectoptions-callback),
[Node HTTPS](https://nodejs.org/api/https.html),
[Node environment options](https://nodejs.org/api/cli.html#node_tls_reject_unauthorizedvalue),
and [Axios request config](https://axios-http.com/docs/req_config).

## Phase 5 mixed integration verification

Run `node --test analyzer/test/phase5Integration.test.js analyzer/test/productionRules.test.js`
from the repository root. The [reviewed manifest](../test/fixtures/phase5-expectations.json)
was written from the fixture source before the first scan. Each row records
rule ID, file, line, severity, route, and expected witness. A null witness
means standalone, `direct` means source and sink only, and a filename
identifies an intermediate definition in the sink file or a helper module.
The test checks both repeated CLI executions and validates their output.

| Fixture | Coverage | Flow | Standalone | Severity counts |
| --- | --- | ---: | ---: | --- |
| `phase5-mixed-vulnerable` | Complete | 8 | 7 | 9 HIGH, 6 MEDIUM |
| `phase5-mixed-safe` | Complete | 0 | 0 | None |
| `phase5-mixed-partial` | Partial | 1 | 1 | 1 HIGH, 1 MEDIUM |
| `phase5-cross-strategy` | Complete | 2 | 2 | 2 HIGH, 2 MEDIUM |
| `phase5-redaction` | Partial | 3 | 3 | 5 HIGH, 1 MEDIUM |

The mixed scan exercises all fifteen rules using a single production
registry execution, a shared model and context, and one taint computation.
The cross-strategy scan preserves independent findings on one line and
collapses converging redirect witnesses. Partial scans retain valid flow
and standalone findings while omitting entities from malformed files.
The safe fixture checks the supported patterns and provides no assurance
about runtime infrastructure, secret values, or opaque provider behavior.

The [retained redaction example](../contracts/examples/phase5-redaction.json)
is generated CLI output. Its synthetic marker values are absent from the
public payload and verbose diagnostics. It retains six verified findings
and a parse diagnostic with a consistent redacted file reference.

## Phase 5 controlled accuracy and performance

Run `node --test analyzer/test/phase5Accuracy.test.js` for the expanded
case-level evaluation. It combines the unchanged 88 Phase 4 labels with
77 new labels in [phase5-accuracy.js](../test/fixtures/phase5-accuracy.js).
The new cases were labeled before their first evaluation. The runner emits
one JSON record per case, including the source fixture, rationale, target
rule result, coverage, and flow or standalone representation. A case
counts once for its target rule. Unrelated findings do not earn credit.
Missing findings under partial coverage and manually labeled unknowns
stay outside binary metrics. No separate holdout was selected.

| Evaluation | TP | FP | TN | FN | Unsupported | Precision / Recall / F1 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Original 15 cases, current replay | 7 | 0 | 6 | 0 | 2 | 100% / 100% / 100% |
| Phase 4 88 cases, current replay | 40 | 0 | 40 | 0 | 8 | 100% / 100% / 100% |
| Expanded 165 cases | 75 | 0 | 75 | 0 | 15 | 100% / 100% / 100% |

Each of the fifteen rules had five TP, five TN, zero FP and FN, and one
unsupported case in the expanded evaluation. All metric denominators
were nonzero. Undefined metrics would be emitted as null. Unsupported
cases were 9.1% of the expanded dataset. They include opaque calls and
generators, dynamic configurations, runtime DNS and symlinks, unknown
serialization or template behavior, and unresolved API provenance.
The datasets differ in composition. These results characterize only
the controlled supported cases.

The provenance index now records modules used by resolved call sites.
The analyzer uses it to skip unnecessary JWT and Weak Cryptography
traversals and to avoid cookie or randomness collection when their
required contexts cannot be present. The production registry still
shares one context and one taint computation. The benchmark reuses the
Phase 4 workloads, three warmups and seven measured runs on Windows x64
with Node 24.13.0. It measures in-process parsing, model building,
taint, and rule dispatch, excluding file I/O and serialization.

| Workload | Phase 4 median ms | Phase 5 before ms | Phase 5 after ms |
| --- | ---: | ---: | ---: |
| 1 file, 140 bytes | 2.11 | 3.38 | 2.01 |
| 8 files, 1,120 bytes | 9.80 | 14.73 | 9.37 |
| 32 files, 4,502 bytes | 28.35 | 65.94 | 31.16 |
| Deep chain, 2,070 bytes | 23.69 | 31.42 | 21.21 |
| Recursion, 97 bytes | 1.18 | 1.59 | 0.80 |
| Cycle, 85 bytes | 0.72 | 1.25 | 0.81 |

Deep and recursive traces retained the expected `RULE_INCOMPLETE` and
`CALL_ANALYSIS_LIMIT` diagnostics. Cyclic tracing terminated. These are
small workloads measured in separate runs and do not establish a
production-scale performance bound.

Phase 5 verification added redaction of decoded URI userinfo copies and
tests for escaped literal copies across public output. It also verifies
that a valid published severity overrides the historical HIGH default for
the three baseline rules. The twelve later entries omit shared severity and
still say `PLANNED` even though they run in production. Their approved
fallbacks apply only when severity is missing. Registry publication and
status reconciliation remain team coordination items.

## Phase 5 handover

The analyzer builds a Program Model from parsed JavaScript and verified
library provenance. One production registry executes the rules through a
shared read-only context. Bounded taint tracing supplies ordered paths,
and static pattern and configuration collection supplies location-based
evidence. The common Finding Builder deduplicates both forms. Serialization
redacts sensitive display values and validates schema 2.0 and references.

| Enabled ID | CWE | Strategy | Current severity |
| --- | --- | --- | --- |
| `SQL_INJECTION` | CWE-89 | TAINT | HIGH |
| `COMMAND_INJECTION` | CWE-78 | TAINT | HIGH |
| `CODE_EXECUTION` | CWE-95 | TAINT | HIGH |
| `OPEN_REDIRECT` | CWE-601 | TAINT | MEDIUM |
| `PATH_TRAVERSAL` | CWE-22 | TAINT | HIGH |
| `SSRF` | CWE-918 | TAINT | HIGH |
| `XSS` | CWE-79 | TAINT | MEDIUM |
| `NOSQL_INJECTION` | CWE-943 | TAINT | HIGH |
| `HARDCODED_CREDENTIALS` | CWE-798 | PATTERN | HIGH |
| `WEAK_CRYPTOGRAPHY` | CWE-327 | PATTERN | MEDIUM |
| `INSECURE_COOKIE_CONFIGURATION` | CWE-614, CWE-1004 | CONFIGURATION | MEDIUM |
| `INSECURE_JWT_VERIFICATION` | CWE-347 | PATTERN | HIGH |
| `ERROR_INFORMATION_EXPOSURE` | CWE-209 | PATTERN | MEDIUM |
| `INSECURE_RANDOMNESS` | CWE-338 | PATTERN | MEDIUM |
| `DISABLED_TLS_VERIFICATION` | CWE-295 | CONFIGURATION | HIGH |

The shared registry supplies types, CWE IDs, strategies, and targets. It
omits severity and still labels the 12 additions `PLANNED`. The three
original rules retain their historical HIGH default. The other twelve use
the individually approved fallbacks in `ruleMetadata.js`. Valid shared
severity takes precedence. The operational inventory comes from
`coverage.enabledRuleIds`. Team publication and metadata reconciliation
remain pending. The schema and registry under
`contracts/threatflow-contracts/` remain untracked runtime dependencies.

The [generated examples](../contracts/examples/) are
`phase5-mixed-vulnerable.json`, `phase5-mixed-safe.json`,
`phase5-mixed-partial.json`, `phase5-cross-strategy.json`,
`phase5-standalone.json`, and the existing `phase5-redaction.json`.
The standalone example comes from `credentials-vulnerable`. The other
examples use their matching fixture directories. From the repository root,
run `node analyzer/scanner.js analyzer/test/fixtures/<fixture>` to
reproduce standard output. Keep historical examples separate from current
runtime results.

- **Jayant, backend and AI.** Accept schema 2.0 and use the emitted
  finding type, CWE IDs, severity and confidence. IDs are deterministic
  for equivalent inputs and scan settings and can change across edits.
  Preserve diagnostics and retained findings under `PARTIAL`. Handle
  null flow and optional route evidence. Send validated redacted evidence
  to logs, storage, APIs, reports, and LLM requests. Raw ASTs, source text,
  internal model state, and exception objects can contain secrets.
  Explanations should stay within the observed evidence and scan scope.
- **Ravish, graph engine.** Use the generated analyzer examples as input.
  Join flow nodes using existing ordered relationship edges and resolve
  function ownership through entities. For standalone findings, display
  the genuine file, line, and optional route association with null flow.
  Preserve distinct IDs for findings that share a line. Compute
  finding-level severity totals from the findings. The analyzer summary
  supplies counts of entities and findings. Retain verified paths from
  partial scans. The current graph engine still expects analyzer schema 1.0.
- **Frontend.** Display the enabled inventory and payload severity,
  confidence, redacted evidence, and complete or partial coverage.
  Standalone findings remain visible when an attack path is unavailable.
  Zero findings means the enabled rules emitted none in the modeled scope.

Backend, graph, frontend, and AI integration have not been verified as
one application. The complete Phase 5 analyzer suite passed 268 tests.

## Phase 6 implementation reference

The five shared entries below are `ADVANCED`, targeted at `FULL`, and
marked `PLANNED`. Their identifiers, CWEs, and strategies come from the
shared registry. Each currently omits severity. Phase 6.0 approves specific
local fallbacks in `rules/ruleMetadata.js`. Valid registry severity takes
precedence, and a supplied invalid value fails validation against schema 2.0.
A rule without an approved fallback must resolve severity before activation.
The registry omissions remain a shared metadata discrepancy. The runtime
enabled the fifteen Phase 5 rules at the Phase 6.0 checkpoint.

| Registry ID | CWE | Approved fallback |
| --- | --- | --- |
| `PROTOTYPE_POLLUTION` | CWE-1321 | `HIGH` |
| `REDOS` | CWE-1333 | `MEDIUM` |
| `MASS_ASSIGNMENT` | CWE-915 | `HIGH` |
| `UNSAFE_DESERIALIZATION` | CWE-502 | `HIGH` |
| `UNRESTRICTED_FILE_UPLOAD` | CWE-434 | `HIGH` |

The shared read-only context exposes parsed Babel ASTs, binding and expression
facts, API provenance, and bounded taint results. The existing rule engine and
Finding Builder support `ADVANCED` candidates with standalone `flow: null` or
with verified source, sink, and ordered relationships. A test-only definition
exercises both forms together. Keep static configuration evidence redacted and
use standalone evidence whenever only a structural or configuration match is
established. Phase 6.0 leaves the scanner and taint engine unchanged. Add
specialized capabilities alongside their first consumers.

| Category | Supported | Partial | Unsupported for this category |
| --- | --- | --- | --- |
| Prototype Pollution | Computed keys in the AST, fixed nested properties and object-literal construction | Dynamic writes, object aliases and separate key/value provenance. Existing key provenance is specialized for query filters | Semantics of merge libraries and general key-validation proofs |
| ReDoS | Regex literal ASTs, lexical binding and bounded HTTP input flow for modeled signatures | Constructor recognition from AST and static literals, with no dedicated pattern resolver | Regex evaluation signatures, input-to-regex evidence and static complexity classification |
| Mass Assignment | Whole request-body sources, statically known object spread and field projection | Assignments, unknown fields and verified MongoDB/Mongoose query API provenance. Payload roles require dedicated flow support | Sensitive field policy, allowlist verification and runtime model-schema enforcement |
| Unsafe Deserialization | Literal-backed options and supported import/binding provenance | General request taint can supply a future modeled parser argument | Verified deserializer signatures, parser input roles and data-only versus object-reconstruction mode classification |
| Unrestricted File Upload | Owned Express upload metadata sources and static options helpers | Existing route and middleware ownership, without upload-middleware configuration association | Upload middleware semantics, file-validation callback analysis, effective storage, size and count restrictions |

For upcoming structural checks, use explicit deterministic bounds and reason
from ASTs or static configuration. Never execute scanned regex patterns,
deserialize scanned data, or invoke scanned middleware. Existing taint traversal
is capped at 128 edges per path, 4,096 steps per sink and 200,000 per scan.
Local calls are bounded by depth 8 and 128 call contexts.

### Phase 6.1 Prototype Pollution

The production registry now enables sixteen rules. `PROTOTYPE_POLLUTION`
uses the shared `ADVANCED` strategy and CWE-1321. Its approved local `HIGH`
severity applies while the registry omits severity. The shared status is
still `PLANNED` and `coverage.enabledRuleIds` reports the runtime inventory.

`model/prototypeWrites.js` recognizes computed `=` assignments to the
lexically unshadowed `Object.prototype` and direct `Object.assign` calls
to that target with one inline object literal source. A constant alias of
the prototype can serve as the target. The sink tracks computed keys and
excludes values, spread sources, and fixed property names. A consequent
guard using strict equality between the unchanged key binding and a known
string narrows the modeled key to a fixed value within that branch.
Ordinary and null-prototype objects are outside this shared-target matcher.

`rules/prototypePollution.js` requires an ordered witness through the existing
bounded taint engine. The two inert fixture projects and `prototypePollution.test.js`
check key flow through a helper and into a merge, unrelated APIs, unchanged
fixed-key and value-only cases, lexical shadowing, and deterministic CLI output.
The fixture named `prototype-safe` contains out-of-scope writes for negative
testing. An empty result does not establish that modifying a shared prototype
is safe.

Arbitrary deep traversal, recursive merges, denylist checks, aliased merge
functions, unverified third-party merge semantics, and runtime replacement
of built-in APIs remain outside the supported model. Runtime reachability,
property descriptors, and prototype freezing are unresolved. This scope can
miss pollution through ordinary targets, other prototypes, or fixed-key writes.

### Phase 6.2 Regular Expression Denial of Service

The runtime enables seventeen rules. The shared `REDOS` entry defines
`ADVANCED` and CWE-1333. It still reports `PLANNED` and omits severity.
The approved `MEDIUM` fallback applies until the registry supplies a valid severity.

`model/regexEvaluation.js` resolves regex literals and lexically unshadowed
`RegExp` calls or constructors with static strings and flags. It follows
unchanged, single-use receiver aliases and static pattern constants using the
existing constant resolver. It recognizes a single input argument at a direct
`.test` or `.exec` call. Regex construction by itself produces no sink.

The structural parser recognizes literal characters, boundary anchors,
capturing groups, alternation and simple quantifiers in the supported subset.
It looks for two anchored shapes with overlapping partitions under an outer
repetition: nested repetition of one literal atom, and two literal alternatives
where one is two copies of the other. Overlap is a potential backtracking
condition. Engine optimizations and actual evaluation cost are unverified.
Supported flags are no flags or `u`. Character classes, escapes, lookaround,
backreferences, custom regex implementations and string-based regex APIs remain
outside the matched scope.

Supported input bounds include fixed string literals and an enclosing `if`
consequent that verifies both primitive string type and length at most 16 on
the same unchanged lexical binding. The rule requires an ordered HTTP-source
witness to the evaluation argument. The finding cites the regex location and
method without copying pattern text. Unknown patterns and input contexts remain
unresolved, including generic type assertions and guards outside the evaluation
branch.

The analyzer performs a bounded structural pass over at most 512 UTF-16 code
units each for pattern and flags, and permits up to 16 nested groups. It uses
no native compilation or evaluation of scanned patterns. Size or depth limits
and malformed structures encountered within the parser's subset produce
`RULE_INCOMPLETE` and `PARTIAL` coverage. Unsupported syntax may yield no
finding. `test/redos.test.js` verifies the CLI, flow relationships,
determinism, and termination on static malformed and over-budget patterns.

### Phase 6.3 Mass Assignment

The production registry enables eighteen rules. `MASS_ASSIGNMENT` uses
the shared CWE-915 and `ADVANCED` strategy. The shared entry still says
`PLANNED` and omits severity. The approved `HIGH` fallback applies while
severity is absent.

For a statically resolved Mongoose model, `create` uses its single record
argument. `updateOne` and `findOneAndUpdate` use the second argument and
recognize the immediate field maps inside `$set` and `$setOnInsert`. Query
filters retain their separate NoSQL role. Options, projections and callbacks
do not enter the record-field role.

The local flow model tracks field selection separately from values. Whole
request-body objects, body-derived computed keys, and object spreads that
preserve uncontrolled fields contribute to the write role. The rule uses
ordered paths from verified Express body sources. It supports bindings,
body destructuring, and the existing bounded local helper analysis. Fixed
object projections, including supported helpers that copy named fields, keep
selected fields independent of tainted values. Model schemas and generic
validation do not establish authorization to write particular fields.

The rule reports potential uncontrolled field selection. It does not infer
privileged attributes, runtime persistence, or authorization bypass. Nested
updates outside the supported operator maps, array and pipeline forms,
instance writes, native driver writes, external field-picking APIs, and
runtime schema and middleware effects remain outside this scope.

The `mass-assignment-vulnerable` fixture includes independent NoSQL Injection
and Mass Assignment paths on one database call, and independent Prototype
Pollution and Mass Assignment sinks sharing a request source. The earlier
`nosql-safe` fixture still has zero NoSQL Injection findings. Its unrestricted
update payload now produces a Mass Assignment finding.

### Phase 6.4 Unsafe Deserialization

`UNSAFE_DESERIALIZATION` is the nineteenth production rule. It uses CWE-502
and the shared `ADVANCED` strategy. The shared registry still says `PLANNED`
and omits severity, so the approved `HIGH` fallback applies.

The rule models one explicit `js-yaml` v4-style configuration. A proven
package `load` call uses argument 0 as serialized data when argument 1 is
a static options object whose schema extends `js-yaml.DEFAULT_SCHEMA` with
the real `js-yaml-js-types.all` export. The upstream add-on documents that
this schema includes JavaScript function reconstruction. The analyzer
recognizes this explicit API shape and does not resolve installed versions,
load either dependency, or establish that a deployed call can execute code.
[Add-on documentation](https://github.com/nodeca/js-yaml-js-types#usage)

CommonJS aliases and other imports supported by package provenance can
identify the loader and type bundle. Static options and schema aliases must
resolve through the existing single-use constant checks. Ordinary JSON
parsing, a restricted YAML schema, bare `load` calls, opaque options, and
unrelated or shadowed bindings do not match. Older YAML APIs, other
deserializers, arbitrary schema composition, and custom callbacks remain
outside this rule's scope.

Findings require ordered source-to-sink evidence into the serialized input
role. Trusted fixed input and configuration alone produce no finding.
Evidence names the API behavior and excludes serialized text. The CLI
fixtures verify separate Unsafe Deserialization and Dangerous Code Execution
findings, helper flow, deduplication, and absence of inert serialized markers
from stdout and verbose stderr.

### Phase 6.5 Unrestricted File Upload

`UNRESTRICTED_FILE_UPLOAD` is the twentieth production rule. It uses CWE-434
and the shared `ADVANCED` strategy. The shared entry still says `PLANNED`
and omits severity, so the approved `HIGH` fallback applies.

`model/uploadConfiguration.js` matches proven Multer factories and direct
`.single`, `.array`, and `.any` middleware registrations on verified Express
routes with static paths. It follows supported constant aliases for the
middleware and static options. The rule reports a disk write when it can
establish both the storage mode and unconditional file acceptance. The
supported disk modes are a fixed `dest` and Multer `diskStorage` with default
or fixed destination. The supported acceptance forms are the documented
default and a simple callback that directly accepts every file. A downstream
handler can reject later processing, but it cannot prevent a disk write
that happens inside earlier upload middleware. [Multer documentation](https://github.com/expressjs/multer#api)

Fixed size and count limits provide context. A recognized zero file count or
size is excluded. Missing size limits alone never trigger CWE-434. Rejecting
or conditional filters, memory storage, and unknown custom storage are
outside this disk-write finding condition. MIME and extension checks do not
establish content validation. Validation of memory buffers and subsequent
persistence still require downstream analysis.

The rule emits route-linked standalone findings with null flow, source, and
sink. Evidence includes the middleware installation and configuration lines
and excludes destination and file content. One middleware registered on two
routes produces distinct findings. Repeated middleware on one route is
deduplicated. Global middleware, dynamic routes and options, custom storage
behavior, runtime deployment, public accessibility, and executable handling
remain unverified.

### Phase 6.7 controlled verification

The production scan executes all twenty rules from the shared registry in
one pass with one parse, one shared rule context, and one taint computation.
The three `BASELINE` entries use their existing `HIGH` defaults when shared
severity is absent. The other seventeen entries still say `PLANNED` and
omit severity, so their approved analyzer-local values apply. A valid
shared severity takes precedence. Tests reject an invalid supplied severity
and verify that unapproved missing severity remains unresolved.

| Rule | CWE | Strategy | Effective severity |
| --- | --- | --- | --- |
| `SQL_INJECTION` | CWE-89 | TAINT | HIGH |
| `COMMAND_INJECTION` | CWE-78 | TAINT | HIGH |
| `CODE_EXECUTION` | CWE-95 | TAINT | HIGH |
| `OPEN_REDIRECT` | CWE-601 | TAINT | MEDIUM |
| `PATH_TRAVERSAL` | CWE-22 | TAINT | HIGH |
| `SSRF` | CWE-918 | TAINT | HIGH |
| `XSS` | CWE-79 | TAINT | MEDIUM |
| `NOSQL_INJECTION` | CWE-943 | TAINT | HIGH |
| `HARDCODED_CREDENTIALS` | CWE-798 | PATTERN | HIGH |
| `WEAK_CRYPTOGRAPHY` | CWE-327 | PATTERN | MEDIUM |
| `INSECURE_COOKIE_CONFIGURATION` | CWE-614, CWE-1004 | CONFIGURATION | MEDIUM |
| `INSECURE_JWT_VERIFICATION` | CWE-347 | PATTERN | HIGH |
| `ERROR_INFORMATION_EXPOSURE` | CWE-209 | PATTERN | MEDIUM |
| `INSECURE_RANDOMNESS` | CWE-338 | PATTERN | MEDIUM |
| `DISABLED_TLS_VERIFICATION` | CWE-295 | CONFIGURATION | HIGH |
| `PROTOTYPE_POLLUTION` | CWE-1321 | ADVANCED | HIGH |
| `REDOS` | CWE-1333 | ADVANCED | MEDIUM |
| `MASS_ASSIGNMENT` | CWE-915 | ADVANCED | HIGH |
| `UNSAFE_DESERIALIZATION` | CWE-502 | ADVANCED | HIGH |
| `UNRESTRICTED_FILE_UPLOAD` | CWE-434 | ADVANCED | HIGH |

Run the historical replays and the expanded evaluation from the repository
root with `node --test --test-reporter=tap analyzer/test/phase3Verification.test.js analyzer/test/phase4Accuracy.test.js analyzer/test/phase5Accuracy.test.js analyzer/test/phase6Accuracy.test.js`.
The Phase 6 runner emits one JSON diagnostic per case with the case ID,
fixture, manual label and justification, observed result, coverage, finding
representation, other rules, and classification. The advanced labels in
`test/fixtures/phase6-accuracy.js` were fixed before the first evaluation.
The Phase 6 evaluation extends the unchanged Phase 5 dataset. Scoring checks
only the named rule, excludes unsupported cases from binary metrics, and
keeps a missing finding under partial coverage out of true negatives.

| Evaluation | TP | FP | TN | FN | Unsupported | Precision / Recall / F1 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Phase 3 historical labels, replayed | 7 | 0 | 6 | 0 | 2 of 15 | 1 / 1 / 1 |
| Phase 4 replay | 40 | 0 | 40 | 0 | 8 of 88 | 1 / 1 / 1 |
| Phase 5 replay | 75 | 0 | 75 | 0 | 15 of 165 | 1 / 1 / 1 |
| Phase 6 controlled | 100 | 0 | 100 | 0 | 20 of 220 | 1 / 1 / 1 |
| Phase 6 preliminary holdout | 3 | 0 | 2 | 0 | 0 of 5 | 1 / 1 / 1 |

Each Phase 6 controlled rule has 5 TP, 5 TN, 0 FP, 0 FN and 1 unsupported
case. Advanced unsupported cases cover unresolved target identity, a dynamic
regex, an opaque update pipeline, unknown parser options and an opaque upload
filter. Holdout metrics are undefined for the negative-only Mass Assignment
and Unsafe Deserialization subsets. The five holdout cases were selected in
the same development process and evaluated before any changes could be made
in response. No fixes resulted from those cases. These selected fixtures
do not establish real-world accuracy.

The historical, Phase 4, Phase 5, and Phase 6 CLI fixtures passed schema 2.0
and semantic validation on 18 paired scans. Repeats matched byte for byte.
The full mixed scan reported 12 flow findings, 8 standalone findings,
13 `HIGH` and 7 `MEDIUM`. Partial scans retained valid findings, while call
and regex limit diagnostics remained visible. Recognized synthetic markers
were absent from complete output and verbose diagnostics. Runtime tests
blocked loading fixture dependencies and checked that `Object.prototype`
was unchanged. Static review found no native evaluation of scanned regexes,
deserialization of scanned input, middleware invocation, or exposure to
runtime fixture network or database operations.

Run `node analyzer/test/phase4Performance.js` for the comparable in-process
workloads and `node analyzer/test/phase6Performance.js` for the larger
controlled sample and end-to-end CLI. The following medians used three
warmups and seven measured runs on Windows x64 and Node v24.13.0.

| Workload | Phase 5 ms | Phase 6 ms |
| --- | ---: | ---: |
| 1 file, 140 bytes | 2.01 | 1.92 |
| 8 files, 1,120 bytes | 9.37 | 7.68 |
| 32 files, 4,502 bytes | 31.16 | 27.43 |
| Deep chain, 2,070 bytes | 21.21 | 21.71 |
| Recursion, 97 bytes | 0.80 | 0.88 |
| Cycle, 85 bytes | 0.81 | 1.29 |
| 64 advanced fixture files, 45,056 bytes, in-process | — | 195.93 |
| 5-file mixed project, 2,348 bytes, end-to-end CLI | — | 693.33 |

The in-process measurements cover parsing through candidate collection and
exclude file I/O and serialization. The CLI includes process startup, scanning,
serialization, and reading JSON in the benchmark parent. Median post-run RSS
was 271.95 MiB for the 64-file in-process workload. The CLI harness measured
72.07 MiB for the parent process. Child peak RSS was not measured. The cyclic
microcase terminated with a valid candidate. The deep and recursive cases
reported the existing limits. Sub-millisecond differences and independently
timed baselines cannot establish a scalability trend.

| Registry ID | CWE | Bounded starting scope and regression cases |
| --- | --- | --- |
| `PROTOTYPE_POLLUTION` | CWE-1321 | Reuse computed-key and object-alias facts. Establish verified write or merge targets and key handling. Test modeled untrusted configuration keys reaching a relevant shared-object write versus fixed properties, null-prototype containers, and verified key filtering. Dynamic merges and unsupported aliases can hide writes. Use flow only if the write and ordered source path are established. |
| `REDOS` | CWE-1333 | Use literal regex ASTs, verified RegExp construction, and modeled input roles. Add a bounded static pattern classifier and trace input at supported methods. Test synthetic ambiguous repetition versus bounded patterns and fixed small inputs. Avoid inferring runtime complexity from syntax alone. Static pattern evidence can be standalone. |
| `MASS_ASSIGNMENT` | CWE-915 | Extend verified persistence signatures to distinguish update or creation payloads from filters. Reuse object-property tracking and require evidence of sensitive field exposure. Test broad input binding versus a fixed allowed field projection. Schema policies, aliases, and field allowlists need bounded modeling. Use a flow only for an established input-to-write witness. |
| `UNSAFE_DESERIALIZATION` | CWE-502 | Resolve a supported parser's actual package and options, then distinguish data-only modes from modes capable of unsafe type reconstruction. Test both safe and unsafe configurations, and unrelated functions named parse. Library versions and opaque loaders need separate scope. Configuration evidence can be standalone. |
| `UNRESTRICTED_FILE_UPLOAD` | CWE-434 | Reuse Express middleware ownership and upload metadata provenance. Verify the upload middleware, storage handling, and supported restrictions. Test a proven permissive upload configuration versus bounded size and type controls. File extensions and client metadata alone do not establish content validation. Prefer standalone configuration findings until a genuine upload flow is modeled. |

### Phase 6 handover and Phase 7 readiness

The Phase 6 CLI examples are in `analyzer/contracts/examples/`. The names
are `phase6-mixed-vulnerable.json`, `phase6-mixed-safe.json`,
`phase6-mixed-partial.json`, `phase6-cross-rules.json`, and
`phase6-upload-standalone.json`. Run `node analyzer/scanner.js` against the
corresponding projects under `analyzer/test/fixtures/` to regenerate them.
The standalone example uses `upload-vulnerable`. Historical examples remain
at their original paths. Compared with Phase 5, the five advanced rules add
four supported flow categories and one route-linked standalone category.
The older `nosql-safe` fixture gains an independent Mass Assignment finding.

- **Jayant, backend and AI.** Use `coverage.enabledRuleIds` for the runtime
  inventory. Preserve finding identity, effective severity, confidence,
  CWE, strategy, diagnostics, and partial results across storage and API
  boundaries. Namespace scan-local IDs by scan. Preserve null references
  and redacted evidence. Validate the AI input and reconcile AI output
  against the originating scan before storing or displaying it.
- **Ravish, graph.** Use actual source, variable and sink IDs and ordered
  relationships. Resolve sink and source function ownership and optional
  route references from emitted entities. Preserve independent findings even
  when they share a source, sink, or route. Keep standalone findings with
  null flow and no fabricated paths. Retain valid findings in partial scans.
  The checked-in graph builder still accepts analyzer schema 1.0.
- **Frontend.** Show the actual enabled inventory, effective severity and
  confidence, redacted evidence, and complete or partial coverage. Render
  standalone findings with their available location and route information.
  Indicate when attack-path evidence is unavailable. Zero findings does not
  establish that a project is secure.

The shared `ai-input.schema.json` requires `scanId`, coverage, risk summary,
and each authoritative finding with separate `attackPaths` and `codeEvidence`
arrays. The shared `ai-output.schema.json` references findings by `findingId`
and includes explanation, remediation, attack-path explanation, `evidenceIds`,
and `pathIds`. Analyzer schema 2.0 supplies the finding and flow witnesses.
Graph path IDs, scan IDs, and the final AI envelope belong to downstream
integration. The analyzer currently emits no structured `codeEvidence` spans.

| AI use | Analyzer evidence available | Remaining work |
| --- | --- | --- |
| Vulnerability explanation | Finding ID, rule, CWE, strategy, file, line, effective severity, confidence, and redacted evidence | Derive bounded evidence IDs and optional redacted spans with provenance |
| Remediation guidance | Rule and verified API, argument role, or configuration evidence as available | Check evidence references. Present recommendations as guidance without changing authoritative findings |
| Attack-path explanation | Ordered flow node IDs, actual endpoints, graph relationships, and route/function ownership where available | Validate downstream path IDs and leave path arrays empty for standalone findings |
| Report generation | Coverage, enabled inventory, diagnostics, and actual finding counts | Derive risk summaries from validated records and carry incomplete coverage into the report |

Analyzer-owned Phase 7 work is to define bounded evidence spans, stable
evidence IDs, selection rules, and tests for redaction and provenance. The
backend owns orchestration, provider selection, envelope assembly, and
post-validation. Treat scanned strings, comments, paths, and evidence as
untrusted data. AI must ignore embedded instructions, preserve authoritative
severity and confidence, and avoid invented endpoints, paths, exploitation
conditions, and claims of complete coverage. Keep credentials out of logs,
storage, reports, and model requests. Phase 6 redaction covers recognized
formats within its tested scope.

The runtime schema and rule registry still come from the untracked shared
contract pack in `contracts/threatflow-contracts/`. Team publication is
pending. A fresh checkout needs the contract pack separately. Full backend,
graph, frontend, database, and AI integration remains unverified.

### Phase 7.1 opt-in code evidence

Analyzer callers can invoke `analyzeProjectWithEvidence(projectPath, workingDirectory)`
from `analyzer.js`. This runs the normal scan and returns `output` and `parseErrors`
alongside `evidenceByFinding` and `primaryEvidenceIds`. The former maps each
finding ID to entries shaped as the shared AI input `codeEvidence` items. The
latter is analyzer-local bookkeeping. A null ID means no primary span was
available. Backend assembly should use only the applicable item arrays.
Normal CLI and programmatic scan output remain analyzer schema 2.0.

Evidence shares the original parser read. The opt-in read checks resolved file
containment and the builder reads only in-memory records from that scan. It
reports one-based inclusive lines and uses Babel's UTF-16 columns internally
to locate exact anchors. Normalization preserves line numbers across CRLF, LF,
and JavaScript Unicode line separators. It never reopens a display path.

Primary spans come from the verified sink or an exact standalone anchor.
Supplementary spans come from the source, ordered witness variables, and
associated route callees. Selection adds zero surrounding lines. Function
and class bodies are omitted. Spans that cannot be resolved or safely fit
within budget are omitted whole, including when no primary span is available.

The analyzer opts in to token capture for at most 256 KiB per file and 1 MiB
of source per scan. It caps indexing at 100,000 AST nodes, considers 512
findings and 4,096 distinct anchor attempts, and looks at at most 16 routes
per finding. Each span is at most six lines and 512 UTF-8 bytes before and
after masking. At most six items per finding and 256 items per scan are
emitted, with a 32 KiB aggregate serialized item budget. These conservative
limits constrain disclosure and evidence work. They do not limit normal scan
parsing or suppress authoritative findings.

The builder masks comments, strings, template fragments, regex and numeric
literals, and escaped token spellings. It then applies the existing contextual
redactor and uses sanitized public file aliases. Preserved code tokens are
still untrusted data and may contain arbitrary identifiers. These excerpts
are not executable code and require separate authorization and privacy review
before external disclosure. Providers must treat evidence as data even when
it contains instruction-like text. The resolved-path check does not establish
atomic containment against concurrent filesystem replacement. Scan stable,
controlled snapshots in deployments that permit concurrently mutable input.

### Phase 7.2 evidence identity and reference validation

Evidence IDs use `evidence_<fileOrdinal>_<startLine>_<startColumn>_<endLine>_<endColumn>`.
The ordinal is one-based over the original project-relative scan inventory
sorted by JavaScript string order. Coordinates are one-based Babel UTF-16
coordinates, with an exclusive end. The evidence item itself still uses
inclusive `startLine` and `endLine` under the shared AI input contract.
IDs do not contain paths, snippet text, secret hashes, timestamps, or random
values. Existing analyzer entity and finding IDs retain their own conventions.

An identical source span has one canonical ID and can be associated with
several findings. Each finding lists that item at most once. Repeated
canonical items in separate `codeEvidence` arrays refer to the same scan-local
identity. A collision with different offsets is rejected. Serialized-item
budgets count each association even when it shares an ID.

IDs and associations are deterministic for equivalent scans with the same
inventory, anchors, and evidence limits. LF and CRLF variants with the same
coordinates produce the same IDs. The same ID may recur in another scan
or after an edit at unchanged coordinates. It provides no global identity
or content-integrity guarantee.

`contracts/validateEvidenceReferences.js` checks evidence against the original
in-memory result after normal analyzer schema and reference validation. It
retains a private copy of the trusted evidence associations and a private
integrity check of the redacted analyzer output. It rejects missing or unknown
finding keys, duplicate or conflicting identities, changed locations,
unapproved associations, changes to authoritative analyzer references, and
bundles from another scan. It exposes no new entity or relationship fields.
The validator applies to the original result object. Serialized copies need
backend-side scan binding and validation. The backend must namespace these
IDs by its persistent scan identity and preserve canonical sharing when
assembling the AI envelope.

### Phase 7.3 analyzer-owned vulnerability context

Call `analyzeProjectWithVulnerabilityContext(projectPath, workingDirectory)`
to add `vulnerabilityContext` to the opt-in evidence result. Normal analyzer
schema 2.0 and CLI output are unchanged. This context is analyzer-local and
does not assemble a shared AI input envelope.

Each context row has three parts:

- `facts` copies the validated finding without re-scoring it. It includes
  real source and sink entities, known function and route ownership, ordered
  flow edges when unambiguous, source trust and available sink API provenance,
  and the validated redacted evidence items and primary item ID. For
  configuration findings, the existing finding evidence is the authoritative
  description of the observed setting. Raw option objects are excluded.
- `ruleKnowledge` documents the supported detector condition and its scope.
  `rules/contextKnowledge.js` covers all twenty rules without redefining
  registry metadata. These descriptions are editorial rule knowledge.
- `uncertainty` lists runtime conditions that affect impact, outcomes the
  scan did not establish, and whether optional evidence is missing.

The context copies coverage and diagnostics and categorizes known file and
analysis-limit diagnostics. An unresolved modeled operation is reported as
such. Unsupported patterns can remain under `COMPLETE` coverage. Zero
findings do not establish security.

Modeled input roles are included only where their source and ordered witness
match the finding. NoSQL filters and Mass Assignment payloads stay separate
even when the same database call produces both findings. These are matching
modeled roles. A property key is not assigned a JavaScript argument index.
Legacy and syntactic detectors can lack API provenance. Standalone findings
carry their real file, evidence, and any verified ownership without a
fabricated flow. If adjacent nodes have ambiguous relationship types,
the validated node witness is preserved and the derived edge list is omitted.

The original scan evidence is validated before context creation. Runtime
conditions stay separate from facts. Context construction never proves
credential validity, a successful exploit, deployment conditions, or impact.
Treat source-derived fields as untrusted data and keep provider disclosure
subject to authorization and privacy review.

### Phase 7.4 ordered and standalone evidence support

The opt-in context includes `evidenceSupport` per finding. Flow steps follow
the authoritative `flow.nodeIds` order and reference existing analyzer
entities. Each step carries a verified source location, its role in the
witness, and applicable binding operations, parameter index, and call site.
Cross-file transitions reflect adjacent analyzer entities. Return flow may
be represented by a callee-to-caller edge. The context does not synthesize
a return entity, function owner, or runtime execution step.

The primary selection and each node step report `available`, `unavailable`,
or `omitted-budget`. IDs are present only for selected, validated evidence.
Evidence omissions leave authoritative findings and flow nodes intact.
`relationshipStatus` distinguishes verified edge types, ambiguous edge types,
and standalone findings. The scan's coverage and diagnostics stay separate
from snippet selection. Valid witnesses from partial scans remain usable.

Standalone findings retain actual null flow, source and sink. Their primary
span comes from the detected configuration or AST location. Existing finding
evidence carries the observed condition, while route and function references
are included only when established. Shared spans can support independent
findings, including flow and standalone findings on the same line.

`graphPathStatus` is `not-assessed` for analyzer flows and `not-applicable`
for standalone findings. The graph engine owns graph IDs, path derivation,
path ranking, and risk context. An ordered analyzer witness is static evidence.
It does not establish graph translation, runtime execution, or successful
exploitation. `evidenceSupport` remains analyzer-local and does not modify
the shared analyzer or AI schemas.

### Phase 7.5 deterministic remediation knowledge

`rules/remediationKnowledge.js` supplies curated general guidance for all
twenty enabled registry identifiers. Every entry covers risk, remediation
principles, contextual considerations, common incorrect fixes, and
verification. The supported detector condition and its limitations remain
in `rules/contextKnowledge.js`. The shared registry supplies classification
and contains no remediation fields. Finding facts, severity and confidence
retain their authoritative values.

The opt-in vulnerability context exposes the catalog as
`remediationKnowledge` alongside `facts`, `ruleKnowledge`, and `uncertainty`.
It is analyzer-local guidance. The shared analyzer output and AI contracts
are unchanged. The catalog returns fixed text and never interpolates
source code, evidence, option values, or credential data. Missing and unknown
rule identifiers fail explicitly.

SQL guidance always distinguishes fixed query structure from bound values.
When provenance confirms a supported `pg` client, the curated variant
describes a fixed statement with positional placeholders and separate values.
For a supported `mysql2` or `mysql2/promise` client, it describes a fixed
prepared statement with `?` placeholders and separate values. Confirm the
deployed driver API and version before applying either variant. Legacy calls
and other drivers keep generic guidance. [node-postgres query documentation](https://node-postgres.com/features/queries) and [mysql2 prepared statements](https://sidorares.github.io/node-mysql2/docs/examples/queries/prepared-statements/select).

Other guidance stays general. For example, select an outbound destination
from a vetted set, or map user input to fixed permitted record fields.
Review suggested application changes against actual authorization, deployment,
and library behavior. These are recommendations for review and testing.
The analyzer does not apply patches, generate personalized advice, or fill
AI output `remediation.summary` or `remediation.suggestedCode`.

### Phase 7.6 deterministic evidence selection

Call `selectEvidenceContext(scan, request, originatingOutput?)` from
`analyzer.js` with the original result of
`analyzeProjectWithVulnerabilityContext`. The immutable context and its
evidence are bound to that result in memory. The optional originating output
must be the exact output object from the same scan. Scan-local ID strings
can recur across scans and cannot authenticate a scan on their own.

The `request.purpose` values below are analyzer-local selection parameters.
They do not add a task enum or other fields to either shared schema.
Detailed requests specify `findingIds`. Reports can select representatives
from the entire scan. An optional `evidenceIds` list restricts candidate
items to existing items associated with the requested findings.

| Purpose | Selection priority |
| --- | --- |
| `explanation` | Primary span, endpoints, witness intermediates, other context |
| `remediation` | Affected operation, applicable verified provenance and curated guidance, then transformation and endpoint spans |
| `attack-path` | Original ordered analyzer witness and endpoints, then intermediate snippets. Graph translation remains unassessed |
| `report` | Full scan summary, severity counts, coverage, enabled inventory and diagnostics, then representative details ordered by authoritative severity and scan order |

Detailed finding rows follow scan order, independent of requested ID order.
Each included row gets its first eligible evidence choice before supplementary
choices are considered. One canonical pool item can serve several rows.
Independent findings keep their IDs. Selection never re-scores findings and
does not produce graph risk or path rankings. Source comments, literals and
filenames do not control purpose or ranking.

| `request.limits` key | Default | Hard maximum |
| --- | ---: | ---: |
| `maxFindings` | 8 | 64 |
| `maxEvidenceItems` | 24 | 128 |
| `maxItemBytes` | 768 | 2,048 |
| `maxEvidenceBytes` | 16 KiB | 32 KiB |
| `maxContextBytes` | 128 KiB | 512 KiB |
| `maxCandidates` | 128 | 512 |
| `maxSupplementaryPerFinding` | 4 | 6 |

Limits are nonnegative integers. Byte budgets measure UTF-8 JSON. Invalid
options, unassociated IDs, and foreign result objects are rejected. The
selector offers no file-path inputs or redaction overrides. It uses the
validated evidence already produced by the scan and performs no parsing,
source reads, or redaction. The authoritative scan is validated before
selection. Optional presentation work is bounded by the limits above.

`ready` means selection fits the requested bounds. It does not guarantee
that every upstream snippet was available or that the scan was complete.
`bounded` means detail or evidence was omitted. Complete authoritative
counts and diagnostics remain in the response. Evidence links distinguish
upstream `unavailable`, `omitted-budget`, and explicitly `not-selected`
items. Spans are excluded whole. If the mandatory summary itself cannot fit,
the selector returns a fixed `unavailable` error envelope instead of an
incomplete report. The original result remains available to the caller.
Backend orchestration owns provider-specific token counting and batching.

On Windows x64 with Node v24.13.0, selection-only report timings over 30
measured calls after five warmups had medians of 0.04 ms for an empty scan,
0.07 ms for a single finding with an oversized source span, 0.72 ms for the
twenty-rule fixture, 0.79 ms for the shared-evidence fixture, 1.02 ms for a
180-finding synthetic project, 0.78 ms for a 51-node witness, and 0.53 ms for
the Phase 6 partial fixture. Each workload used a completed analyzer scan.
Timing includes reference validation and excludes scanning and provider work.

### Phase 7.7 privacy and untrusted-content boundary

| Boundary | Current analyzer behavior |
| --- | --- |
| Normal JSON, findings, entities and diagnostics | The serializer applies `safeEvidence.js` before schema and semantic validation. File aliases preserve references when a path would leak recognized data or disrupt diagnostic formatting. |
| Source and sink displays, ordered flow and standalone context | The opt-in context uses the redacted public entities and finding evidence. Model-derived context is limited to verified IDs, coordinates and modeled roles. Raw configuration objects are excluded. |
| Code evidence | Source and parser tokens remain internal to the scan. The builder masks literals, comments and escaped tokens, applies contextual redaction, and omits unsupported or over-budget spans whole. |
| Evidence selection and remediation | Selection validates the originating scan and returns only authorized, already-redacted items. Curated guidance is fixed text. Source data cannot set the task or select a rule. |
| CLI, exceptions and debug | Stdout contains validated JSON. Verbose stderr uses sanitized diagnostics. Public directory and read failures use fixed messages without native error details. There is no raw-source debug mode. Internal parser and Program Model helpers are for trusted callers. |
| Retained examples | Phase 5 and 6 examples are generated CLI output checked for recognized fixture markers. Adversarial source remains confined to static test fixtures. |

Known values are masked before generic URI-userinfo, private-key, or JWT-like
shape handling. This keeps a recognized complete sensitive value protected even
when a substring also matches a generic pattern. Supported representations
include decoded JavaScript literals, their JSON-escaped spellings, URI userinfo
and decoded copies, and single-pass URI component encodings. Selected local
path patterns and display control characters are also masked. Evidence IDs
contain scan-local coordinates only. Production rule IDs and finding counts
are independent of the evidence budget.

The analyzer scans discovered JavaScript files. Evidence uses their original
in-memory source snapshot and does not read `.env`, other files, or newer source
content. The opt-in result retains redacted snippets and reference metadata.
Internal parse records become eligible for garbage collection after analysis.
The analyzer controls neither downstream persistence nor provider retention.

`test/evidencePrivacy.test.js` uses inert role markers, JSON-shaped data,
fabricated identifiers, instruction-like comments, an oversized comment,
and synthetic credential markers. Structural tests preserve actual findings
and witnesses, reject tampered scan objects through existing validation, and
check complete serialized outputs. Legitimate source selectors can still
contain instruction-like text as JSON string data. These tests verify analyzer
boundaries without testing model resistance. Arbitrary encodings, partial
secret fragments, and unrecognized values are outside the redaction guarantee.

Jayant's backend should place trusted instructions separately from scanned
data, gate source access and tools by authorization, and constrain model
output to the shared AI schema. Validate finding, evidence, and graph-path
references against the originating scan and the particular finding. Reject
invented references, preserve severity and confidence, and keep recognized
secrets out of logs, storage and provider requests. Enforce provider budgets
and handle AI failure independently of the deterministic scan. Schema-valid
text still requires factual grounding checks. These controls belong to the
backend. Phase 7.7 neither implements nor verifies them and does not establish
LLM resistance to prompt injection.

### Phase 7.8 contract compatibility and integration handover

The checked shared pack under `contracts/threatflow-contracts/` still uses
analyzer 2.0, graph 2.0, and AI input/output 1.0. The scan envelope has no
top-level schema version. These match Phase 7.0. The checked-in graph builder
still expects analyzer 1.0. The shared pack remains untracked and requires
team publication. Backend adapter migration, persisted scan identity,
graph 2.0 path generation, AI orchestration, and frontend integration remain
external dependencies.

**Jayant.** Call `analyzeProjectWithVulnerabilityContext(projectPath,
workingDirectory)` on a server-authorized project. Validate the returned scan
and use `selectEvidenceContext(scan, { purpose, findingIds, evidenceIds, limits })`
for a bounded view. `findingIds` are required for detailed requests when a scan
has findings, and `evidenceIds` are optional. The limits table above defines
defaults and hard ceilings. Selection requires the original in-memory scan.
Persisted results need backend scan binding and reference validation. Omitted
evidence stays absent. `bounded` preserves authoritative totals. `unavailable`
means the mandatory selection summary could not fit. Carry diagnostics in the
scan record and UI. The AI input contract has coverage and no diagnostics key.

| Required AI input field | Type and source | Owner and validation |
| --- | --- | --- |
| `schemaVersion`, `scanId` | Constant `1.0`, nonempty ID string | Backend owns the envelope version and persistent scan ID. |
| `coverage.status`, `coverage.enabledRuleIds` | `COMPLETE`/`PARTIAL` and registry ID array from `output.coverage` | Analyzer supplies both. Preserve actual scope and enabled inventory. |
| `riskSummary` | Severity count map, nullable overall severity, finding and path counts | Graph derives from the authoritative scan. Backend checks complete counts and real path totals. |
| `findings[].finding` | Validated analyzer finding object from `output.findings` or selected `facts.finding` | Analyzer supplies all required keys. IDs are scan-local. Nullable `source`, `sink`, `route`, and `flow` stay nullable. Preserve severity, confidence, location and redacted evidence. |
| `findings[].codeEvidence` | Array of `{id, file, startLine, endLine, content, redacted}` | Analyzer supplies these through `evidenceByFinding`, or dereference selected row `evidenceIds` against the selected pool. Files are sanitized project-relative paths. Lines are one-based. Validate membership, canonical identity, range, redaction and ownership. Use an empty array if unavailable. |
| `findings[].attackPaths` | Array of objects with `id`, `findingId`, nullable `routeId`, `nodeIds`, `edgeIds`, and `severity` | Graph owns path and node/edge identities. Backend checks ownership and ordered adjacency. Use an empty array for standalone or unresolved paths. |

All keys above are required by the shared analyzer-to-AI mapping. Nullable
values are still present as keys. Context-only fields such as remediation
knowledge, evidence support, and diagnostic categories stay outside the
strict envelope. Selected counts represent the complete scan. A bounded
selection is not a complete findings collection for a full AI request.

**Ravish.** Use real analyzer source/sink IDs and `flow.nodeIds`, and join
function and route references through analyzer relationships. Ordered analyzer
witnesses are static data flow. Graph owns its node/edge IDs and paths. Preserve
standalone findings with null flow and the valid findings of partial scans.
Backend joins graph paths and analyzer evidence by the originating scan and
finding ID. Independent findings can share a sink or evidence item.

**Frontend.** Keep deterministic findings separate from generated guidance.
Link explanations to available evidence, display redaction, and indicate when
path explanations or optional evidence are unavailable. Preserve complete or
partial coverage indicators and keep the underlying scan available if AI fails.

#### Reproducible examples and verification

Run `node analyzer/test/phase7Examples.js --write` to regenerate the eleven
files under `analyzer/contracts/examples/ai-evidence/`. They contain actual
selected analyzer contexts. The three mixed examples cover vulnerable, safe,
and partial reports. `flow-explanation.json` shows a SQL finding,
`cross-file-witness.json` shows the SSRF analyzer witness, and
`standalone-credential.json` shows the remediation context. The remaining
files cover a route-linked upload, shared evidence, a budget-limited report,
redaction of the adversarial fixture, and the Phase 5 sensitive-data regression.
Historical analyzer outputs are
kept separately. No file in this directory is a complete AI envelope or a
generated AI response.

`test/phase7Compatibility.test.js` validates actual finding, coverage and
code-evidence fields against the shared AI input schema and regenerates the
examples on each run to verify determinism. A separate **test-only** case
validates a complete empty AI input using the actual safe scan, the existing
AI fixture's version and ID, and the existing graph-safe fixture's zero-risk
summary. No graph paths are borrowed or manufactured. Nonempty full-envelope
validation awaits a matching graph 2.0 result and real backend scan assembly.

#### Grounding cases for Jayant's validator

The shared `ai-completed.json`, `ai-failed.json`, and `ai-queued.json` are
synthetic lifecycle fixtures, not LLM output. The analyzer test validates their
structure. Use the following cases for backend semantic verification:

| Case | Expected backend decision |
| --- | --- |
| Real finding and its own selected evidence IDs | Accept references only when both belong to the stored originating scan and finding. |
| Same scan-local ID from a different scan, invented finding/evidence ID, or another finding's evidence ID | Reject even when the string has a valid shape. |
| Unknown graph path, or any path cited for a standalone finding | Reject. Standalone explanations require null path explanation and empty path IDs. |
| Changed severity/confidence or a fabricated exploitation outcome | Preserve analyzer metadata and reject unsupported statements. AI output has no authoritative severity/confidence fields. |
| Secret text, unsupported certainty, or omitted partial coverage limitations | Reject or withhold the output. Keep the deterministic scan readable. |

Validate insight IDs and citations per finding and verify report priorities
against actual findings. Structural validation cannot establish factual
grounding. Only authorized, redacted data may leave the process. Provider,
token budgets, persistence, and model failure handling remain backend work.

#### Phase 7 final verification and performance

Run `node analyzer/test/phase7Performance.js` to compare the normal scan,
opt-in evidence and context capture, and selection on an existing scan.
The checkpoint used Windows x64 and Node v24.13.0, three warmups and nine
measured runs per operation. Scan timings include reads and analysis but
exclude CLI startup and caller serialization. Selection includes reference
validation and excludes rescanning. No isolated peak-memory or provider
measurements were taken.

| Fixture | Source bytes | Findings | Evidence associations / unique | Item bytes / full evidence map bytes | Normal / opt-in scan ms | Single / up to eight / capped selection ms |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| Five-file mixed project | 2,348 | 20 | 50 / 37 | 6,701 / 7,072 | 19.260 / 24.326 | 0.262 / 1.076 / 0.237 |
| Generated 180-finding project | 4,569 | 180 | 256 / 256 | 31,940 / 35,129 | 38.004 / 53.268 | 1.031 / 1.029 / 1.183 |
| Oversized source | 307,229 | 1 | 0 / 0 | 0 / 18 | 2.383 / 4.142 | 0.042 / 0.087 / 0.068 |

The extraction budget counts serialized evidence items. Finding keys and
array framing account for the larger map size. The selector separately
limits total serialized context. Tests verify selection does not reparse,
reread, or repeat redaction. Opt-in capture still incurs token collection,
context projection, redaction, and reference validation. Larger projects
can retain all authoritative findings while exhausting the evidence budget.
The measurements are local controlled samples.

The checkpoint suite includes the historical controlled replays and the
Phase 6 220-case evaluation, plus evidence snapshot, identity, redaction,
budget, and fixture-assisted compatibility regressions. The remediation and
explanation modes have analyzer-owned data ready for assembly. Attack-path
explanations still need validated graph context where a path exists. Reports
retain authoritative coverage and counts. All four require backend-owned
orchestration and separate verification of actual model behavior.

#### Phase 8 verification plan

1. Have a teammate who did not develop the rules select unfamiliar JavaScript
   projects and candidate benchmark cases. Record source, license, revision,
   dependencies and how the benchmark establishes ground truth. Keep projects
   with unsupported languages or unreachable fixture assumptions visible as
   limitations. Use inert local snapshots and never install or run them.
2. Freeze rule-specific expected outcomes and evidence anchors before any
   analyzer runs. Keep reviewers blind to results where practical. Deduplicate
   cases against the Phase 3–6 development sets and disclose any overlap.
3. Compare findings against frozen labels. Record false positives, false
   negatives, unresolved behavior, and partial coverage separately. Preserve
   the original results before changing a rule. Add qualifying failures to
   regression tests and remove them from untouched holdout claims.
4. Exercise larger controlled projects under time, memory, and evidence limits.
   Check scan-root containment, safe termination, repeat stability, redaction,
   shared evidence IDs, cross-file witnesses, and bounded context selection.
   Report analyzer scan time and preparation overhead separately from any
   provider timing.
5. Jayant owns authorized model evaluation after graph and backend assembly
   are available. Compare each explanation and recommendation with the
   authoritative finding, cited redacted evidence, graph path if available,
   and coverage. Score invented or wrong-scan references, unsupported impact,
   altered severity/confidence, privacy leaks, standalone path fabrication,
   and misleading treatment of partial or zero-finding scans. Keep provider
   failures separate from analyzer correctness.

The Phase 6 controlled corpus and same-development holdout remain regression
material. They do not establish real-world accuracy. Phase 8 can begin with
analyzer-only evaluation while graph publication and actual AI evaluation
remain separate dependencies.

## Phase 3 integration example

`analyzer/contracts/examples/phase3-role-flow.json` is actual CLI output
from `analyzer/test/fixtures/phase3-role-flow`. Regenerate it with
`node analyzer/scanner.js analyzer/test/fixtures/phase3-role-flow` from the
repository root. The example exercises an Express source, a local helper
return, explicit shell argument flow, direct process arguments, and an
redirect sink that was extraction-only when the example was generated.
The Phase 1 and Phase 3 examples remain historical references. Current
scans include the expanded enabled-rule list and can report redirect findings.

Jayant's backend should accept schema 2.0, preserve diagnostics and partial
coverage, and keep the serialized entity and finding references intact.
Ravish's graph engine still advertises a 1.0 input gate. Its 2.0 migration
needs to accept distinct definition and parameter IDs, additional
string-valued sink kinds, and verified ordered finding paths without
inferring a finding from an extraction-only sink. Provenance, safety facts,
and call-site details remain internal. Shared schema and registry publication
is pending. The runtime needs the untracked contract pack, and full
application integration remains unverified.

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

## Phase 8 release checkpoint

The [frozen quickstart and teammate handover](../contracts/README.md)
links to actual CLI and evidence examples. The production inventory above
has eight TAINT, five PATTERN, two CONFIGURATION, and five ADVANCED rules.
The shared registry labels three rules BASELINE and seventeen PLANNED and
omits severity for all twenty. Effective severity uses the approved local
fallbacks when absent. A valid authoritative severity takes precedence.
Use `coverage.enabledRuleIds` to identify the rules enabled in a scan.

| Evaluation | TP | TN | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Historical controlled, 220 cases with 20 unsupported | 100 | 100 | 0 | 0 | 100% | 100% | 100% |
| Initial unfamiliar, 40 cases | 17 | 20 | 0 | 3 | 100% | 85% | 91.89% |
| Expanded unfamiliar, 43 cases | 20 | 20 | 0 | 3 | 100% | 86.96% | 93.02% |

Historical metrics exclude the 20 unsupported cases. Three successful
supplemental cases followed review of the initial misses. Detection code
did not change between unfamiliar evaluations. The retained misses cover
PostgreSQL instance provenance, extraction-only Node VM calls, and
randomness outside recognized security-sensitive contexts. The cases share
the analyzer's development process and do not establish independent
benchmark results or general real-world accuracy. The full suite passed
327 tests.

Install locked dependencies with `npm ci --prefix analyzer` from the
repository root. The package requires Node.js 18 or newer. Phase 8 used
Node.js 24.13.0 on Windows x64. The shared analyzer schema and registry
must exist under `contracts/threatflow-contracts/`.

Run `node analyzer/scanner.js <project-directory>` for schema 2.0 JSON.
Add `--verbose` for sanitized diagnostics on stderr. Run
`node --test analyzer/test/*.test.js` for the full regression suite.
See the [contract handover](../contracts/README.md) for the evidence
and programmatic APIs, integration ownership, and generated examples.

Phase 8 corrected mixed-case URI credential leakage and a traversal
failure on deep valid JavaScript. The [security verification record](../test/fixtures/phase8-release-safety.md)
documents the fixes, resource limits, measured performance, and remaining
boundaries. The [unfamiliar evaluation](../test/fixtures/phase8-evaluation.md)
covers one supported positive and one safe case per rule and retains three
additional misses at documented scope boundaries. See the linked records
for the initial and final metrics and the evaluation's independence limits.

For Phase 9, identify the intended contract pack and compare it with the
distributed copy if supplied. Publish shared contracts separately, then
verify dependency installation, tests, CLI scans, and evidence selection
from a clean checkout before freezing the interface. Verify downstream
graph, backend, frontend, persistence, and live AI integration separately.
