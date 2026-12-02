const { VISITOR_KEYS } = require('@babel/types');
const { getProgramModelContext } = require('../model/programModel');
const { getRouteContext } = require('../extractors/routeExtractor');
const { getSourceContext } = require('../extractors/sourceExtractor');
const { getSinkContext } = require('../extractors/sinkExtractor');

const MAX_SPAN_BYTES = 512;
const MAX_SPAN_LINES = 6;
const MAX_ITEMS_PER_FINDING = 6;
const MAX_SCAN_BYTES = 32 * 1024;
const MAX_SCAN_ITEMS = 256;
const MAX_INDEX_NODES = 100000;
const MAX_FINDINGS = 512;
const MAX_ANCHOR_ATTEMPTS = 4096;
const BUDGET = Symbol('evidence budget');
const unavailable = Object.freeze({ status: 'unavailable', evidenceId: null });
const omittedBudget = Object.freeze({ status: 'omitted-budget', evidenceId: null });
const MASKED = new Set(['string', 'template', 'regexp', 'num', 'bigint', 'decimal', 'CommentLine', 'CommentBlock', '#!...']);
const ANCHORS = new Set(['AssignmentExpression', 'CallExpression', 'NewExpression', 'OptionalCallExpression',
  'ObjectProperty', 'VariableDeclarator', 'MemberExpression', 'OptionalMemberExpression', 'Identifier']);

function indexSnapshot(snapshot, budget) {
  const anchors = new Map();
  const stack = [[snapshot.ast.program, null]];
  while (stack.length) {
    if (budget.nodes-- <= 0) return BUDGET;
    const [node, parentAnchor] = stack.pop();
    const anchor = ANCHORS.has(node.type) && node.type !== 'Identifier' ? node : parentAnchor;
    if (node.loc && ANCHORS.has(node.type)) {
      const key = `${node.loc.start.line}:${node.loc.start.column + 1}`;
      const earlier = anchors.get(key);
      if (!earlier || earlier.end - earlier.start < node.end - node.start) anchors.set(key, node);
    }
    if (anchor && node.loc && /Literal$/.test(node.type)) {
      const key = `${node.loc.start.line}:${node.loc.start.column + 1}`;
      if (!anchors.has(key)) anchors.set(key, anchor);
    }
    for (const field of VISITOR_KEYS[node.type] ?? []) {
      const value = node[field];
      if (Array.isArray(value)) {
        for (const child of value) if (child) stack.push([child, anchor]);
      } else if (value) stack.push([value, anchor]);
    }
  }
  return anchors;
}

function firstOverlappingToken(tokens, start) {
  let low = 0;
  let high = tokens.length;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    if (tokens[mid].end <= start) low = mid + 1;
    else high = mid;
  }
  return low;
}

function excerpt(snapshot, node, redact) {
  const { start, end, loc } = node ?? {};
  if (!loc || !Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end <= start || end > snapshot.source.length) return null;
  if (end - start > MAX_SPAN_BYTES || loc.end.line - loc.start.line >= MAX_SPAN_LINES) return BUDGET;
  const original = snapshot.source.slice(start, end);
  if (Buffer.byteLength(original) > MAX_SPAN_BYTES) return BUDGET;
  const pending = [node];
  let inspected = 0;
  while (pending.length) {
    const child = pending.pop();
    if (++inspected > MAX_SPAN_BYTES) return BUDGET;
    if (/Function|Method|Class/.test(child.type ?? '')) return null;
    for (const key of VISITOR_KEYS[child.type] ?? []) {
      const value = child[key];
      if (Array.isArray(value)) {
        for (const part of value) if (part) pending.push(part);
      } else if (value) pending.push(value);
    }
  }
  let content = '';
  let offset = start;
  let visible = false;
  const tokens = snapshot.evidenceTokens;
  for (let index = firstOverlappingToken(tokens, start); tokens[index]?.start < end; index++) {
    const token = tokens[index];
    const { label } = token;
    if (token.start < start || token.end > end || ['function', 'class', '=>'].includes(label)) return null;
    const gap = snapshot.source.slice(offset, token.start);
    if (/\S/u.test(gap)) return null;
    const spelling = snapshot.source.slice(token.start, token.end);
    const mask = MASKED.has(label) || spelling.includes('\\');
    if (!mask) visible = true;
    content += gap + (mask ? '[REDACTED]' + (spelling.match(/\r\n|[\n\r\u2028\u2029]/gu) ?? []).join('') : spelling);
    offset = token.end;
  }
  const tail = snapshot.source.slice(offset, end);
  if (!visible || /\S/u.test(tail)) return null;
  content = redact(content + tail).replace(/\r\n|[\r\u2028\u2029]/gu, '\n');
  if (Buffer.byteLength(content) > MAX_SPAN_BYTES) return BUDGET;
  if (!content.trim()) return null;
  return { startLine: loc.start.line, endLine: loc.end.line, content,
    redacted: content !== original.replace(/\r\n|[\r\u2028\u2029]/gu, '\n') };
}

function routeSpan(route) {
  return getRouteContext(route)?.node.callee;
}

function buildCodeEvidence(model, output, parsedFiles, evidenceLinks) {
  const context = getProgramModelContext(model);
  const files = new Map(parsedFiles.filter(({ evidenceTokens }) => evidenceTokens).map((record) => [record.file, record]));
  const parsed = new Set(parsedFiles.filter(({ ast }) => ast).map(({ file }) => file));
  const publicFiles = new Map(model.files.map(({ path }, index) => [path, output.files[index].path]));
  const ordinals = new Map([...publicFiles.keys()].sort().map((file, index) => [file, index + 1]));
  const evidenceById = new Map();
  const sources = new Map(model.sources.map((record) => [record.id, record]));
  const sinks = new Map(model.sinks.map((record) => [record.id, record]));
  const routes = new Map(model.routes.map((record) => [record.id, record]));
  const indexes = new Map();
  const budget = { nodes: MAX_INDEX_NODES };
  let bytes = 0;
  let count = 0;
  let attempts = 0;
  const evidenceByFinding = Object.fromEntries(model.findings.map(({ id }) => [id, []]));
  const primaryEvidenceIds = Object.fromEntries(model.findings.map(({ id }) => [id, null]));

  function at(file, line, column) {
    if (!files.has(file) || !Number.isInteger(column)) return null;
    if (!indexes.has(file)) indexes.set(file, indexSnapshot(files.get(file), budget));
    const index = indexes.get(file);
    return index === BUDGET ? BUDGET : index.get(`${line}:${column}`);
  }

  for (const finding of model.findings.slice(0, MAX_FINDINGS)) {
    if (count >= MAX_SCAN_ITEMS || bytes >= MAX_SCAN_BYTES || attempts >= MAX_ANCHOR_ATTEMPTS) break;
    const items = evidenceByFinding[finding.id];
    const seen = new Map();
    const steps = new Map();
    function add(file, node) {
      if (!publicFiles.has(file)) return unavailable;
      if (node === BUDGET || (!files.has(file) && parsed.has(file))) return omittedBudget;
      if (!node || !files.has(file)) return unavailable;
      if (!Number.isSafeInteger(node.start) || !Number.isSafeInteger(node.end) || !node.loc) return unavailable;
      const { start, end } = node.loc;
      if (![start.line, start.column, end.line, end.column].every(Number.isSafeInteger)) return unavailable;
      if (start.line < 1 || start.column < 0 || end.column < 0 || end.line < start.line ||
          (end.line === start.line && end.column <= start.column)) return unavailable;
      const id = `evidence_${ordinals.get(file)}_${start.line}_${start.column + 1}_${end.line}_${end.column + 1}`;
      const existing = evidenceById.get(id);
      if (existing && (existing.start !== node.start || existing.end !== node.end)) {
        throw new Error('Conflicting code evidence coordinates.');
      }
      if (seen.has(id)) return seen.get(id);
      if (items.length >= MAX_ITEMS_PER_FINDING || count >= MAX_SCAN_ITEMS || attempts >= MAX_ANCHOR_ATTEMPTS) return omittedBudget;
      attempts++;
      let item = existing?.item;
      if (!item) {
        const span = excerpt(files.get(file), node, context.redactEvidence);
        if (span === BUDGET) return omittedBudget;
        if (!span) return unavailable;
        item = { id, file: publicFiles.get(file), ...span };
        evidenceById.set(id, { item, start: node.start, end: node.end });
      }
      const size = Buffer.byteLength(JSON.stringify(item));
      if (bytes + size > MAX_SCAN_BYTES) return omittedBudget;
      bytes += size;
      count++;
      items.push(item);
      const selected = { status: 'available', evidenceId: id };
      seen.set(id, selected);
      return selected;
    }

    let primary;
    if (finding.flow) {
      const sink = sinks.get(finding.flow.sinkId);
      const source = sources.get(finding.flow.sourceId);
      const node = getSinkContext(sink)?.node;
      primary = add(sink.file, node);
      steps.set(sink.id, primary);
      steps.set(source.id, add(source.file, getSourceContext(source)?.node));
      for (const id of finding.flow.nodeIds.slice(1, -1)) {
        const details = context.bindingDetails.get(id);
        const selection = items.length >= MAX_ITEMS_PER_FINDING ? omittedBudget : details
          ? add(details.file, at(details.file, details.line, details.column)) : unavailable;
        steps.set(id, selection);
      }
    } else {
      primary = add(finding.file, at(finding.file, finding.line, finding.column));
    }
    primaryEvidenceIds[finding.id] = primary.evidenceId;
    evidenceLinks?.set(finding.id, { primary, steps });
    for (const id of finding.routeIds.slice(0, 16)) {
      if (items.length >= MAX_ITEMS_PER_FINDING) break;
      const route = routes.get(id);
      if (route) add(route.file, routeSpan(route));
    }
  }
  return { evidenceByFinding, primaryEvidenceIds };
}

module.exports = { buildCodeEvidence };
