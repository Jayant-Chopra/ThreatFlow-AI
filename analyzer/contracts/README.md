# Analyzer contract utilities

The authoritative schema and registry live in the repository's
`contracts/threatflow-contracts/` directory. The analyzer resolves this path
relative to its own module, independent of the caller's working directory.
Deployments using these utilities must retain the same relative directory layout.
Schema and registry files load on first use. A missing or invalid contract
raises a configuration error instead of falling back to a bundled copy.

`validateAnalyzerOutput(output)` checks the target 2.0 shape and returns
`{ valid, errors }`. Errors identify the instance path, schema path, keyword,
message and keyword parameters. Reference integrity, flow adjacency and other
semantic checks are outside this utility. The legacy CLI and programmatic
entry points continue emitting 1.0.

`getImplementedRuleMetadata(type)` reads metadata from the shared registry for
the three baseline rule IDs. It returns `null` for other IDs, even when they
appear in the target schema or registry.
