const { performance } = require('node:perf_hooks');
const { parseSource } = require('../parser');
const { buildProgramModel } = require('../model/programModel');
const { analyzeTaint } = require('../taint/taintAnalyzer');
const { collectFindingCandidates } = require('../analyzer');
const { IMPLEMENTED_RULE_IDS } = require('../rules/ruleMetadata');

const regular = (index) =>
  `function handler${index}(){ const source=req.query.value; const moved=source; exec(moved); eval(source); }`;
const deep = [
  'const v0=req.query.value;',
  ...Array.from({ length: 130 }, (_, index) => `const v${index + 1}=v${index};`),
  'exec(v130);'
].join('\n');
const workloads = [
  ...[1, 8, 32].map((size) => [`size-${size}`, Array.from({ length: size }, (_, index) => regular(index))]),
  ['deep', [deep]],
  ['recursive', ['function loop(x){return loop(x);} loop(req.query.value);']],
  ['cycle', ['const a=req.query.value; const b=a; exec(b);']]
];
const commandImport = "import {exec} from 'node:child_process'; ";

function median(times) {
  return Number(times.sort((a, b) => a - b)[3].toFixed(2));
}

for (const [name, files] of workloads) {
  const sources = files.map((file) => commandImport + file);
  const coreTimes = [];
  const totalTimes = [];
  let model, taint, candidates;
  for (let run = 0; run < 10; run++) {
    const start = performance.now();
    const parsed = sources.map((source, index) => parseSource(`fixture${index}.js`, source));
    model = buildProgramModel(parsed);
    if (name === 'cycle') {
      const [a, b] = model.variables;
      model.relationships.push({ from: b.id, to: a.id, type: 'VARIABLE_TO_VARIABLE' });
    }
    taint = analyzeTaint(model);
    const core = performance.now();
    candidates = collectFindingCandidates(model, taint, parsed);
    const end = performance.now();
    if (run >= 3) {
      coreTimes.push(core - start);
      totalTimes.push(end - start);
    }
  }
  process.stdout.write(JSON.stringify({
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    enabled: IMPLEMENTED_RULE_IDS.length,
    name,
    files: files.length,
    bytes: sources.reduce((total, source) => total + Buffer.byteLength(source), 0),
    functions: model.functions.length,
    sources: model.sources.length,
    sinks: model.sinks.length,
    edges: model.relationships.length,
    coreMs: median(coreTimes),
    withRulesMs: median(totalTimes),
    candidates: candidates.length,
    diagnostics: [...model.diagnostics, ...(taint.diagnostics ?? [])].map(({ code }) => code)
  }) + '\n');
}
