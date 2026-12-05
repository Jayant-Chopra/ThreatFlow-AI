const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const traverse = require('@babel/traverse').default;
const { analyzeProject } = require('../analyzer');
const { validateAnalyzerOutput } = require('../contracts/validateAnalyzerOutput');
const { buildProgramModel } = require('../model/programModel');
const { buildInternalFindings } = require('../output/findingBuilder');
const { parseDiscoveredFiles, parseSource } = require('../parser');
const { createRuleRegistry } = require('../rules/ruleRegistry');
const { IMPLEMENTED_RULE_IDS, getRegisteredRuleMetadata } = require('../rules/ruleMetadata');
const { sqlInjectionRule } = require('../rules/sqlInjection');
const { scanProject } = require('../scanner');
const { analyzeTaint } = require('../taint/taintAnalyzer');

// The names and values below are arbitrary test markers, not security checks.
const fixtureSource = [
  "import { inspectFixture as check } from './fixture-api.js';",
  "const marker = 'phase25-example';",
  'check({ fixtureFlag: true });'
].join('\n');

function candidate(file, line, title) {
  return { file, line, title, severity: 'LOW', confidence: 'MEDIUM', evidence: title };
}

const patternRule = {
  id: 'HARDCODED_CREDENTIALS',
  detectionMethod: 'PATTERN',
  requires: ['parsedFiles'],
  run({ parsedFiles }) {
    const candidates = [];
    for (const { file, ast } of parsedFiles) {
      traverse(ast, {
        VariableDeclarator({ node }) {
          if (node.id.name === 'marker' && node.init?.value === 'phase25-example') {
            candidates.push(candidate(file, node.loc.start.line, 'Synthetic declaration marker'));
          }
        }
      });
    }
    return candidates;
  }
};

const configurationRule = {
  id: 'DISABLED_TLS_VERIFICATION',
  detectionMethod: 'CONFIGURATION',
  requires: ['parsedFiles'],
  run({ parsedFiles }) {
    const candidates = [];
    for (const { file, ast } of parsedFiles) {
      traverse(ast, {
        CallExpression(call) {
          const { callee, arguments: [options] } = call.node;
          if (callee.type !== 'Identifier' || options?.type !== 'ObjectExpression') {
            return;
          }
          const binding = call.scope.getBinding(callee.name)?.path;
          if (binding?.isImportSpecifier() && binding.node.imported.name === 'inspectFixture' &&
              binding.parentPath.node.source.value === './fixture-api.js' &&
              options.properties.some((property) => property.type === 'ObjectProperty' && !property.computed &&
                property.key.name === 'fixtureFlag' && property.value.type === 'BooleanLiteral' && property.value.value)) {
            candidates.push(candidate(file, call.node.loc.start.line, 'Synthetic configuration marker'));
          }
        }
      });
    }
    return candidates;
  }
};

function scanTestRules(definitions, parsedFiles, provideTaint = false) {
  const programModel = buildProgramModel(parsedFiles);
  const registry = createRuleRegistry(definitions);
  const taintResult = provideTaint ? analyzeTaint(programModel) : null;
  const candidates = registry.execute({ programModel, parsedFiles, taintResult });
  programModel.findings = buildInternalFindings(programModel, candidates);
  return programModel.toOutput(registry.listRules().map(({ id }) => id));
}

test('pattern and configuration rules inspect a taint-free project without requesting taint', () => {
  const parsed = parseSource('fixture.js', fixtureSource);
  const output = scanTestRules([patternRule, configurationRule], [parsed]);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.deepEqual(output.sources, []);
  assert.deepEqual(output.sinks, []);
  assert.deepEqual(output.relationships, []);
  assert.deepEqual(output.findings.map(({ id, type, detectionMethod, file, line, severity, confidence, evidence }) =>
    [id, type, detectionMethod, file, line, severity, confidence, evidence]), [
    ['finding_001', patternRule.id, 'PATTERN', 'fixture.js', 2, 'LOW', 'MEDIUM', 'Synthetic declaration marker'],
    ['finding_002', configurationRule.id, 'CONFIGURATION', 'fixture.js', 3, 'LOW', 'MEDIUM', 'Synthetic configuration marker']
  ]);
  for (const { flow, source, sink, route, routeIds } of output.findings) {
    assert.deepEqual({ flow, source, sink, route, routeIds },
      { flow: null, source: null, sink: null, route: null, routeIds: [] });
  }
});

test('runs standalone strategies and the existing taint rule through one registry', () => {
  const fixture = path.join(__dirname, 'fixtures/pipeline-vulnerable');
  const parsed = [...parseDiscoveredFiles(scanProject(fixture)), parseSource('fixture.js', fixtureSource)];
  const output = scanTestRules([patternRule, sqlInjectionRule, configurationRule], parsed, true);
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.deepEqual(output.findings.map(({ detectionMethod }) => detectionMethod), ['PATTERN', 'TAINT', 'CONFIGURATION']);
  assert.equal(output.findings[0].flow, null);
  assert.ok(output.findings[1].flow.nodeIds.length >= 2);
  assert.equal(output.findings[2].flow, null);
});

test('executes four synthetic strategies together with the existing context, builder and serializer', () => {
  const taintRule = {
    id: 'XSS',
    detectionMethod: 'TAINT',
    requires: ['taintResult'],
    run(context) {
      // Reuse an existing fixture path to test the interface, without checking for XSS.
      const [sink] = context.programModel.sinks;
      const result = context.getSinkTaint(sink.id);
      const [flow] = result.arguments[0].paths;
      return [{
        ...candidate(sink.file, sink.line, 'Synthetic flow evidence'),
        sourceId: flow.sourceId,
        sinkId: sink.id,
        nodeIds: [flow.sourceId, ...flow.relationships.map(({ to }) => to)],
        routeIds: context.getRouteIdsForFlow(flow.sourceId, sink.id)
      }];
    }
  };
  const advancedRule = {
    id: 'REDOS',
    detectionMethod: 'ADVANCED',
    requires: ['parsedFiles', 'taintResult'],
    run(context) {
      // Exercise ownership and an already modeled flow using test-only evidence.
      const edge = context.programModel.relationships.find(({ type }) => type === 'ROUTE_TO_FUNCTION');
      const route = context.getEntity(edge.from);
      const handler = context.getEntity(edge.to);
      const [sink] = context.programModel.sinks;
      const [flow] = context.getSinkTaint(sink.id).arguments[0].paths;
      assert.ok(context.getParsedFile(handler.file)?.ast);
      return [{
        file: handler.file,
        line: handler.line,
        title: 'Synthetic ownership evidence',
        evidence: 'Synthetic ownership evidence',
        confidence: 'MEDIUM',
        functionId: handler.id,
        routeIds: [route.id]
      }, {
        ...candidate(sink.file, sink.line, 'Synthetic advanced flow evidence'),
        sourceId: flow.sourceId,
        sinkId: sink.id,
        nodeIds: [flow.sourceId, ...flow.relationships.map(({ to }) => to)],
        routeIds: context.getRouteIdsForFlow(flow.sourceId, sink.id)
      }];
    }
  };
  const fixture = path.join(__dirname, 'fixtures/pipeline-vulnerable');
  const parsed = [...parseDiscoveredFiles(scanProject(fixture)), parseSource('fixture.js', fixtureSource)];
  const definitions = [taintRule, patternRule, configurationRule, advancedRule];
  const output = scanTestRules(definitions, parsed, true);
  assert.deepEqual(output, scanTestRules(definitions, parsed, true));
  assert.deepEqual(validateAnalyzerOutput(output), { valid: true, errors: [] });
  assert.deepEqual(output.findings.map(({ id, detectionMethod }) => [id, detectionMethod]), [
    ['finding_001', 'TAINT'], ['finding_002', 'PATTERN'],
    ['finding_003', 'CONFIGURATION'], ['finding_004', 'ADVANCED'], ['finding_005', 'ADVANCED']
  ]);
  assert.ok(output.findings[0].flow.nodeIds.length >= 2);
  assert.ok(output.findings.slice(1, 4).every(({ flow }) => flow === null));
  assert.deepEqual(output.findings[3].routeIds, [output.routes[0].id]);
  assert.equal(output.findings[3].severity, getRegisteredRuleMetadata('REDOS').severity);
  assert.deepEqual(output.findings[4].flow, output.findings[0].flow);
});

test('rejects invalid standalone locations, metadata and references through the builder', () => {
  const parsed = [parseSource('fixture.js', fixtureSource), parseSource('broken.js', 'const = ;')];
  const model = buildProgramModel(parsed);
  const [valid] = createRuleRegistry([patternRule]).execute({ programModel: model, parsedFiles: parsed });
  for (const [override, expected] of [
    [{ file: 'missing.js' }, /parsed Program Model file/],
    [{ file: 'broken.js' }, /parsed Program Model file/],
    [{ line: 0 }, /positive line/],
    [{ evidence: ' ' }, /non-empty evidence/],
    [{ confidence: 'UNKNOWN' }, /confidence/],
    [{ severity: 'UNKNOWN' }, /severity/],
    [{ routeIds: ['route_missing'] }, /unknown route/],
    [{ functionId: 'function_missing' }, /unknown function/],
    [{ nodeIds: ['source_missing', 'sink_missing'] }, /requires source and sink/]
  ]) {
    assert.throws(() => buildInternalFindings(model, [{ ...valid, ...override }]), expected);
  }
});

test('ordinary scans enable only implemented production rules', () => {
  const fixtures = path.join(__dirname, 'fixtures');
  for (const [project, count] of [['pipeline-vulnerable', 3], ['pipeline-safe', 0]]) {
    const output = analyzeProject(path.join(fixtures, project));
    assert.deepEqual(output.coverage.enabledRuleIds, IMPLEMENTED_RULE_IDS);
    assert.equal(output.findings.length, count);
    assert.ok(output.findings.every(({ type }) => IMPLEMENTED_RULE_IDS.includes(type)));
  }
});

test('parses rule-like modules inside the scanned project without loading or registering them', () => {
  const output = analyzeProject(path.join(__dirname, 'fixtures/rule-discovery'));
  assert.equal(output.coverage.status, 'COMPLETE');
  assert.deepEqual(output.coverage.enabledRuleIds, IMPLEMENTED_RULE_IDS);
  assert.deepEqual(output.files, [{ path: 'rules/untrustedRule.js', language: 'JavaScript', status: 'PARSED' }]);
  assert.deepEqual(output.findings, []);
  assert.deepEqual(output.diagnostics, []);
});
