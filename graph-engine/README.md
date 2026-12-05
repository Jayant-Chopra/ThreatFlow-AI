# @threatflow/graph-engine

The **Attack Graph & Risk Engine** for ThreatFlow AI (`schemaVersion: "2.0"`).

It consumes static analysis output adhering to ThreatFlow Analyzer Schema 2.0 (`contracts/threatflow-contracts/schemas/analyzer.schema.json`) and produces strictly validated Graph Schema 2.0 output (`contracts/threatflow-contracts/schemas/graph.schema.json`):
1. **React Flow Graph (`nodes`, `edges`)**: Typed entity and finding nodes (`route`, `function`, `source`, `variable`, `sink`, `finding`) with deterministic non-overlapping column positions and relationship-backed edges (`SINK_TO_FINDING` plus validated analyzer relationships).
2. **Evidence-Backed Attack Paths (`attackPaths`)**: Ordered `nodeIds` and adjacent `edgeIds` constructed strictly from `finding.flow.nodeIds` and grounded `ROUTE_TO_FUNCTION` → `FUNCTION_TO_SOURCE` links (supporting multiple routes, `routeId: null` when unknown, and never guessing by file/line proximity).
3. **Disjoint Finding Classification (`standaloneFindingIds`, `unresolvedFindingIds`)**: Separates flowless findings (`PATTERN`, `CONFIGURATION`, standalone `ADVANCED`) from findings whose expected flow or references could not be validated.
4. **Deterministic Risk Summary (`riskSummary`)**: Severity counts (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), maximum `overallSeverity` (`null` when zero findings), `findingCount`, and `attackPathCount`.
5. **Shared Chokepoints (`chokepoints`)**: Internal nodes (`function`, `source`, `variable`, `sink`) shared across at least two distinct attack paths, excluding route entry and finding endpoints.

---

## Architecture

```
                  [ Analyzer Output (Schema 2.0) ]
                                 │
                                 ▼
                       ┌──────────────────┐
                       │   graphBuilder   │ ── Schema 2.0 validation, ID maps, finding nodes & edges
                       └──────────────────┘
                                 │
                                 ▼
                       ┌──────────────────┐
                       │   pathAnalyzer   │ ── Flow & route validation, standalone/unresolved split
                       └──────────────────┘
                                 │
                                 ▼
                       ┌──────────────────┐
                       │    riskScorer    │ ── Deterministic severity ranking & finding counts
                       └──────────────────┘
                                 │
                                 ▼
                       ┌──────────────────┐
                       │ chokepointEngine │ ── Shared internal nodes across >= 2 attack paths
                       └──────────────────┘
                                 │
                                 ▼
                       ┌──────────────────┐
                       │   layoutEngine   │ ── Non-overlapping column coordinates
                       └──────────────────┘
                                 │
                                 ▼
                  [ Graph Output (Schema 2.0) ]
```

---

## Running Tests

Requires Node.js 18 or later:

```bash
cd graph-engine
npm test
```

Watch mode:

```bash
npm run test:watch
```

---

## API Reference

### `analyzeAttackGraph(analyzerOutput)`
Consumes validated Analyzer 2.0 JSON and returns:
- `schemaVersion`: `"2.0"`
- `nodes`: React Flow nodes (`id`, `type`, `data: { label, entityId, severity }`, `position`)
- `edges`: React Flow edges (`id`, `source`, `target`, `type: "default"`, `data: { relationshipType }`)
- `attackPaths`: Sorted paths (`id`, `findingId`, `routeId`, `nodeIds`, `edgeIds`, `severity`)
- `standaloneFindingIds`: IDs of standalone findings with no flow
- `unresolvedFindingIds`: IDs of findings whose expected flow or route references failed validation
- `riskSummary`: `{ severityCounts, overallSeverity, findingCount, attackPathCount }`
- `chokepoints`: `[{ nodeId, attackPathIds, pathCount }]`

### `buildAiPathContext(graphOutput, findingId)`
Returns `{ findingId, attackPaths, riskSummary }` linking a finding to its attack paths for backend AI prompt context (`ai-input.schema.json`).
