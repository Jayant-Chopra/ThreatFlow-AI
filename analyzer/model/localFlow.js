const traverse = require('@babel/traverse').default;
const { VISITOR_KEYS } = require('@babel/types');
const { identifyPrototypeWrite } = require('./prototypeWrites');
const { addSafety, commonSafety, getGuardFacts, getHtmlTextTemplateFact, getSafetyTransform } = require('./safetyFacts');

const UNKNOWN_KEY = Symbol('computed property');
const QUERY_KEY_INPUT = Symbol('query key provenance');
const RECORD_FIELD_INPUT = Symbol('record field provenance');
const INTERPRETED_QUERY_KEYS = new Set(['$where', '$regex', '$expr']);
const EMPTY = { refs: new Map(), objects: [] };
const STRING_OPERATIONS = new Set(['STRING_CONCATENATION', 'TEMPLATE_LITERAL']);

function expressionKind(node) {
  if (['StringLiteral', 'NumericLiteral', 'BooleanLiteral', 'NullLiteral'].includes(node?.type)) {
    return 'CONSTANT';
  }
  if (node?.type === 'BinaryExpression' && node.operator === '+') {
    return 'STRING_CONCATENATION';
  }
  if (node?.type === 'TemplateLiteral') {
    return 'TEMPLATE_LITERAL';
  }
  return node?.type === 'ArrayExpression' ? 'ARRAY' : 'EXPRESSION';
}

function merge(values, operation) {
  const refs = new Map();
  const objects = new Set();
  for (const value of values) {
    for (const [id, operations] of value.refs) {
      const previous = refs.get(id) ?? [];
      refs.set(id, [...new Set([...previous, ...operations, ...(operation ? [operation] : [])])]);
    }
    for (const object of value.objects) {
      objects.add(object);
    }
  }
  const safety = operation ? [] : commonSafety(values);
  return { refs, objects: [...objects], ...(safety.length ? { safety } : {}),
    ...(values.some(({ unknownReturn }) => unknownReturn) ? { unknownReturn: true } : {}) };
}

function keyOf(node, computed) {
  if (!computed && node?.type === 'Identifier') {
    return node.name;
  }
  return ['StringLiteral', 'NumericLiteral'].includes(node?.type) ? String(node.value) : UNKNOWN_KEY;
}

function mergeStates(a, b) {
  const bindings = new Map();
  for (const binding of new Set([...a.bindings.keys(), ...b.bindings.keys()])) {
    bindings.set(binding, merge([a.bindings.get(binding) ?? EMPTY, b.bindings.get(binding) ?? EMPTY]));
  }
  const objects = new Map(a.objects);
  for (const [id, right] of b.objects) {
    const left = a.objects.get(id);
    if (!left || left === right) {
      objects.set(id, right);
      continue;
    }
    const properties = new Map();
    for (const key of new Set([...left.keys(), ...right.keys()])) {
      properties.set(key, merge([left.get(key) ?? EMPTY, right.get(key) ?? EMPTY]));
    }
    objects.set(id, properties);
  }
  return { bindings, objects };
}

function fork(state, forceWeak = false) {
  return {
    ...state, bindings: new Map(state.bindings), objects: new Map(state.objects),
    weakWrites: state.weakWrites || forceWeak
  };
}

const MAX_CALL_DEPTH = 8;
const MAX_CALL_CONTEXTS = 128;

function analyzeLocalFlow(parsedFiles, {
  sourceIdsByNode, destructuredSourcesByNode, variableIdsByBinding,
  functionIdsByNode, resolveCall, getApiProvenance, addVariable, connectVariable, inspectSink, onExpression, onCall, onLimit
}) {
  const functions = new Map();
  const programs = [];
  const fileStates = new Map();
  const constantSummaries = new Map();
  const descriptors = new WeakMap();
  const labels = new Map();
  const history = new Map();
  const usedBaseIds = new Set();
  const reference = (id) => ({ refs: new Map([[id, []]]), objects: [] });
  let nextObject = 0;
  let callContexts = 0;

  for (const { ast, file } of parsedFiles.filter((record) => record?.ast)) {
    traverse(ast, {
      Program(path) { programs.push({ path, file }); },
      Function(path) {
        const id = functionIdsByNode.get(path.node);
        if (id) {
          functions.set(id, { id, file, path });
        }
      }
    });
  }

  function flatten(value, state, seen = new Set()) {
    if (value.objects.length === 0) {
      return value;
    }
    const fields = [{ refs: value.refs, objects: [] }];
    for (const object of value.objects) {
      if (!seen.has(object)) {
        seen.add(object);
        for (const [key, field] of state.objects.get(object) ?? []) {
          if (key !== QUERY_KEY_INPUT && key !== RECORD_FIELD_INPUT) {
            fields.push(flatten(field, state, seen));
          }
        }
      }
    }
    const flattened = merge(fields);
    return { ...flattened, ...(value.unknownReturn ? { unknownReturn: true } : {}) };
  }

  function queryRisk(value, state, interpreted = false, visited = new Map()) {
    const scalar = value.safety?.some(({ kind, context, guarantee }) =>
      context === 'nosql-scalar' && ['conversion', 'validation'].includes(kind) &&
      ['string', 'number', 'boolean', 'integer'].includes(guarantee));
    const inputs = [{ ...value, refs: scalar && !interpreted ? new Map() : value.refs, objects: [] }];
    for (const object of value.objects) {
      const previous = visited.get(object);
      if (previous === true || previous === interpreted) {
        continue;
      }
      visited.set(object, interpreted);
      for (const [key, field] of state.objects.get(object) ?? []) {
        if (key === RECORD_FIELD_INPUT) continue;
        inputs.push(queryRisk(field, state,
          interpreted || key === QUERY_KEY_INPUT || key === UNKNOWN_KEY || INTERPRETED_QUERY_KEYS.has(key), visited));
      }
    }
    return merge(inputs);
  }

  function recordFields(value, state, update = false) {
    const scalar = value.safety?.some(({ context }) => context === 'nosql-scalar');
    const inputs = [{ ...value, refs: scalar ? new Map() : value.refs, objects: [] }];
    for (const object of value.objects) {
      const fields = state.objects.get(object);
      if (!fields) continue;
      inputs.push(fields.get(RECORD_FIELD_INPUT) ?? EMPTY);
      if (update) {
        for (const operator of ['$set', '$setOnInsert']) {
          if (fields.has(operator)) inputs.push(recordFields(fields.get(operator), state));
        }
      }
    }
    return merge(inputs);
  }

  function describe(value, state, kind) {
    const sourceIds = [];
    const variableIds = [];
    const operationsById = {};
    const flattened = flatten(value, state);
    for (const [id, operations] of flattened.refs) {
      (id.startsWith('source_') ? sourceIds : variableIds).push(id);
      const nested = operations.filter((operation) => operation !== kind);
      if (nested.length) {
        operationsById[id] = nested;
      }
    }
    return {
      kind, sourceIds, variableIds, ...(Object.keys(operationsById).length ? { operationsById } : {}),
      ...(flattened.safety?.length ? { safety: flattened.safety } : {}),
      ...(flattened.unknownReturn ? { unknownReturn: true } : {})
    };
  }

  function getProperty(value, key, state) {
    const choices = value.refs.size || !value.objects.length
      ? [{ refs: value.refs, objects: [], unknownReturn: value.unknownReturn }] : [];
    for (const id of value.objects) {
      const fields = state.objects.get(id);
      if (!fields) {
        continue;
      }
      if (key === UNKNOWN_KEY) {
        for (const [fieldKey, field] of fields) {
          if (fieldKey !== QUERY_KEY_INPUT && fieldKey !== RECORD_FIELD_INPUT) {
            choices.push(field);
          }
        }
      } else {
        choices.push(fields.get(key) ?? EMPTY);
        if (fields.has(UNKNOWN_KEY)) {
          choices.push(fields.get(UNKNOWN_KEY));
        }
      }
    }
    return merge(choices);
  }

  function remember(binding, value, state) {
    state.bindings.set(binding, state.weakWrites ? merge([state.bindings.get(binding) ?? EMPTY, value]) : value);
    if (!state.frame.callSite) {
      const definitions = history.get(binding) ?? [];
      definitions.push(value);
      history.set(binding, definitions);
    }
  }

  function readIdentifier(path, state, writeTarget = false) {
    if (!writeTarget && !path.isReferencedIdentifier()) {
      return EMPTY;
    }
    const binding = path.scope.getBinding(path.node.name);
    if (!binding) {
      return EMPTY;
    }
    if (binding.scope.getFunctionParent()?.path.node !== path.scope.getFunctionParent()?.path.node) {
      return state.frame.callSite ? state.bindings.get(binding) ?? EMPTY : merge(history.get(binding) ?? []);
    }
    return state.bindings.get(binding) ?? EMPTY;
  }

  function propertyLabel(name, key) {
    return key === UNKNOWN_KEY ? `${name}[*]` : /^[$A-Z_a-z][$\w]*$/.test(key)
      ? `${name}.${key}` : `${name}[${JSON.stringify(key)}]`;
  }

  function writeDefinition(value, state, name, node, bindingId, kind, operation, definitionId) {
    const id = definitionId ?? addVariable(name, state.frame.file, node, bindingId, kind, state.frame.callSite);
    const scalar = { ...value, objects: [] };
    connectVariable(describe(scalar, state, operation), id, kind);
    return { ...value, refs: value.objects.length && !value.refs.size ? new Map() : reference(id).refs };
  }

  function nameObjects(value, state, name, bindingId, node) {
    for (const id of value.objects) {
      if (labels.has(id)) {
        continue;
      }
      labels.set(id, { name, bindingId });
      const fields = new Map(state.objects.get(id));
      state.objects.set(id, fields);
      for (const [key, field] of fields) {
        if (key === QUERY_KEY_INPUT || key === RECORD_FIELD_INPUT) {
          continue;
        }
        const label = propertyLabel(name, key);
        const location = field.site ?? node;
        nameObjects(field, state, label, bindingId, location);
        if (field.refs.size) {
          fields.set(key, writeDefinition(field, state, label, location, bindingId, 'PROPERTY', 'EXPRESSION'));
        }
      }
    }
  }

  function memberTarget(target, state) {
    const receiver = visit(target.get('object'), state);
    const keyValue = target.node.computed ? visit(target.get('property'), state) : EMPTY;
    return { receiver, key: keyOf(target.node.property, target.node.computed), keyValue };
  }

  function assign(target, value, state, kind, operation, declarationSources, preparedMember) {
    if (target.isIdentifier()) {
      const binding = target.scope.getBinding(target.node.name);
      const bindingId = state.frame.parameterIds?.get(binding) ?? variableIdsByBinding.get(binding);
      if (!bindingId) {
        return;
      }
      const sourceId = declarationSources?.get(bindingId);
      const input = sourceId ? merge([value, reference(sourceId)]) : value;
      const definitionId = kind === 'DECLARATION' && !state.frame.callSite && !usedBaseIds.has(bindingId)
        ? bindingId : undefined;
      if (definitionId) {
        usedBaseIds.add(definitionId);
      }
      nameObjects(input, state, target.node.name, bindingId, target.node);
      remember(binding, writeDefinition(input, state, target.node.name, target.node, bindingId, kind, operation,
        definitionId), state);
      return;
    }
    if (target.isObjectPattern()) {
      for (const property of target.get('properties')) {
        if (property.isObjectProperty()) {
          const key = keyOf(property.node.key, property.node.computed);
          assign(property.get('value'), getProperty(value, key, state), state, kind, 'EXPRESSION', declarationSources);
        }
      }
      return;
    }
    if (target.isArrayPattern()) {
      target.get('elements').forEach((element, index) => {
        if (element.node) {
          assign(element, getProperty(value, String(index), state), state, kind, 'EXPRESSION', declarationSources);
        }
      });
      return;
    }
    if (target.isMemberExpression()) {
      const { receiver, key, keyValue } = preparedMember ?? memberTarget(target, state);
      for (const id of receiver.objects) {
        const old = state.objects.get(id) ?? new Map();
        const fields = new Map(old);
        if (key === UNKNOWN_KEY) {
          fields.set(QUERY_KEY_INPUT, merge([old.get(QUERY_KEY_INPUT) ?? EMPTY, flatten(keyValue, state)]));
          fields.set(RECORD_FIELD_INPUT, merge([old.get(RECORD_FIELD_INPUT) ?? EMPTY, flatten(keyValue, state)]));
        }
        const owner = labels.get(id);
        const label = owner ? propertyLabel(owner.name, key) : null;
        if (label) {
          nameObjects(value, state, label, owner.bindingId, target.node);
        }
        const written = label ? writeDefinition(value, state, label, target.node, owner.bindingId, 'PROPERTY', operation) : value;
        // A dynamic key or multi-object receiver does not justify killing old fields.
        fields.set(key, state.weakWrites || key === UNKNOWN_KEY || receiver.objects.length !== 1 || receiver.refs.size
          ? merge([old.get(key) ?? EMPTY, written]) : written);
        state.objects.set(id, fields);
      }
    }
  }

  function literalObject(path, state) {
    const fields = new Map();
    const elements = path.isArrayExpression() ? path.get('elements') : path.get('properties');
    elements.forEach((element, index) => {
      if (!element.node) {
        return;
      }
      if (element.isSpreadElement()) {
        const input = visit(element.get('argument'), state);
        const spread = flatten(input, state);
        fields.set(UNKNOWN_KEY, merge([fields.get(UNKNOWN_KEY) ?? EMPTY, spread]));
        if (element.parentPath.isObjectExpression()) {
          fields.set(QUERY_KEY_INPUT, merge([fields.get(QUERY_KEY_INPUT) ?? EMPTY, queryRisk(input, state)]));
          fields.set(RECORD_FIELD_INPUT, merge([fields.get(RECORD_FIELD_INPUT) ?? EMPTY, recordFields(input, state)]));
        }
      } else if (path.isArrayExpression()) {
        fields.set(String(index), { ...visit(element, state), site: element.node });
      } else if (element.isObjectProperty()) {
        const keyValue = element.node.computed ? visit(element.get('key'), state) : EMPTY;
        const key = keyOf(element.node.key, element.node.computed);
        const value = visit(element.get('value'), state);
        if (key === UNKNOWN_KEY) {
          fields.set(QUERY_KEY_INPUT, merge([fields.get(QUERY_KEY_INPUT) ?? EMPTY, flatten(keyValue, state)]));
          fields.set(RECORD_FIELD_INPUT, merge([fields.get(RECORD_FIELD_INPUT) ?? EMPTY, flatten(keyValue, state)]));
        }
        fields.set(key, { ...(key === UNKNOWN_KEY ? merge([fields.get(key) ?? EMPTY, value]) : value), site: element.node });
      }
    });
    const id = ++nextObject;
    state.objects.set(id, fields);
    return { refs: new Map(), objects: [id] };
  }

  function join(state, left, right) {
    const surviving = Boolean(left.terminated) === Boolean(right.terminated) ? mergeStates(left, right) :
      (left.terminated ? right : left);
    Object.assign(state, { bindings: surviving.bindings, objects: surviving.objects, terminated: left.terminated && right.terminated });
  }

  function applyGuard(test, state, truthy) {
    const owner = test.scope.getFunctionParent()?.path.node;
    const origin = (node) => getApiProvenance(state.frame.file, node);
    for (const { binding, fact } of getGuardFacts(test, origin, truthy)) {
      const value = state.bindings.get(binding);
      if (value && binding.scope.getFunctionParent()?.path.node === owner) {
        state.bindings.set(binding, addSafety(value, fact));
      }
    }
  }

  function walkChildren(path, state) {
    const values = [];
    for (const key of VISITOR_KEYS[path.node.type] ?? []) {
      const children = path.get(key);
      for (const child of Array.isArray(children) ? children : [children]) {
        values.push(visit(child, state));
        if (key === 'body' && Array.isArray(children) &&
            (state.terminated || ['BreakStatement', 'ContinueStatement'].includes(child.node?.type))) {
          break;
        }
      }
    }
    return merge(values);
  }

  function evaluate(path, state) {
    if (path.isFunction()) {
      return EMPTY;
    }
    if (path.isReturnStatement() || path.isThrowStatement()) {
      const value = visit(path.get('argument'), state);
      if (path.isReturnStatement()) {
        state.frame.returns.push({ value, objects: new Map(state.objects) });
      }
      state.terminated = true;
      return EMPTY;
    }
    if (path.isVariableDeclarator()) {
      const init = path.get('init');
      if (init.node) {
        assign(path.get('id'), visit(init, state), state, 'DECLARATION', expressionKind(init.node),
          new Map((destructuredSourcesByNode.get(path.node) ?? []).map(({ variableId, sourceId }) => [variableId, sourceId])));
      }
      return EMPTY;
    }
    if (path.isAssignmentExpression() && !['&&=', '||=', '??='].includes(path.node.operator)) {
      const left = path.get('left');
      const right = path.get('right');
      const member = left.isMemberExpression() ? memberTarget(left, state) : null;
      const prior = path.node.operator === '=' ? EMPTY :
        member ? getProperty(member.receiver, member.key, state) :
          left.isIdentifier() ? readIdentifier(left, state, true) : visit(left, state);
      const kind = path.node.operator === '+=' ? 'STRING_CONCATENATION' : expressionKind(right.node);
      const next = visit(right, state);
      inspectPrototypeWrite(path, state);
      const value = path.node.operator === '=' ? next :
        merge([prior, next], STRING_OPERATIONS.has(kind) ? kind : 'EXPRESSION');
      assign(left, value, state, 'ASSIGNMENT', kind, undefined, member);
      return value;
    }
    if (path.isUpdateExpression()) {
      const target = path.get('argument');
      const member = target.isMemberExpression() ? memberTarget(target, state) : null;
      const value = member ? getProperty(member.receiver, member.key, state) : readIdentifier(target, state, true);
      assign(target, merge([value], 'EXPRESSION'), state, 'ASSIGNMENT', 'EXPRESSION', undefined, member);
      const { safety, ...updated } = value;
      return updated;
    }
    if (path.isIfStatement() || path.isConditionalExpression()) {
      const test = path.get('test');
      visit(test, state);
      const left = fork(state);
      const right = fork(state);
      applyGuard(test, left, true);
      applyGuard(test, right, false);
      const a = visit(path.get('consequent'), left);
      const b = visit(path.get('alternate'), right);
      join(state, left, right);
      return merge([a, b]);
    }
    if (path.isLogicalExpression() || path.isAssignmentExpression()) {
      const left = path.get('left');
      const member = path.isAssignmentExpression() && left.isMemberExpression() ? memberTarget(left, state) : null;
      const a = member ? getProperty(member.receiver, member.key, state) :
        path.isAssignmentExpression() && left.isIdentifier() ? readIdentifier(left, state, true) : visit(left, state);
      const branch = fork(state);
      const b = visit(path.get('right'), branch);
      if (path.isAssignmentExpression()) {
        assign(left, b, branch, 'ASSIGNMENT', expressionKind(path.node.right), undefined, member);
      }
      join(state, state, branch);
      return merge([a, b]);
    }
    if (path.isTryStatement()) {
      const attempted = fork(state, true);
      visit(path.get('block'), attempted);
      const recovered = { ...fork(state, true), ...mergeStates(state, attempted) };
      visit(path.get('handler'), recovered);
      join(state, attempted, recovered);
      const finalizer = fork(state, true);
      visit(path.get('finalizer'), finalizer);
      join(state, state, finalizer);
      return EMPTY;
    }
    if (path.isSwitchStatement()) {
      visit(path.get('discriminant'), state);
      const entry = fork(state);
      for (const clause of path.get('cases')) {
        const optional = { ...fork(state, true), ...mergeStates(entry, state) };
        visit(clause, optional);
        join(state, state, optional);
      }
      return EMPTY;
    }
    if (path.isLoop()) {
      const optional = fork(state, true);
      if (path.isForStatement()) {
        visit(path.get('init'), optional);
        visit(path.get('test'), optional);
        visit(path.get('body'), optional);
        visit(path.get('update'), optional);
      } else if (path.isDoWhileStatement()) {
        visit(path.get('body'), optional);
        visit(path.get('test'), optional);
      } else {
        walkChildren(path, optional);
      }
      join(state, state, optional);
      return EMPTY;
    }
    if (path.isObjectExpression() || path.isArrayExpression()) {
      return literalObject(path, state);
    }
    if (path.isSequenceExpression()) {
      let value = EMPTY;
      for (const expression of path.get('expressions')) {
        value = visit(expression, state);
      }
      return value;
    }
    if (path.isUnaryExpression({ operator: 'void' })) {
      visit(path.get('argument'), state);
      return EMPTY;
    }
    if (path.isMemberExpression() || path.isOptionalMemberExpression()) {
      const value = visit(path.get('object'), state);
      if (path.node.computed) {
        const computed = path.isOptionalMemberExpression() ? fork(state) : state;
        visit(path.get('property'), computed);
        if (computed !== state) {
          join(state, state, computed);
        }
      }
      return getProperty(value, keyOf(path.node.property, path.node.computed), state);
    }
    if (path.isIdentifier()) {
      return readIdentifier(path, state);
    }
    if (path.isCallExpression() || path.isOptionalCallExpression() || path.isNewExpression()) {
      visit(path.get('callee'), state);
      const args = path.get('arguments');
      const called = path.isOptionalCallExpression() ? fork(state) : state;
      const values = args.map((argument) => visit(argument, called));
      const write = identifyPrototypeWrite(path);
      inspectSink(path, write?.inputs ?? args, (input) =>
        descriptors.get(input.node) ?? describe(EMPTY, called, expressionKind(input.node)), {
        isObject: (index) => Boolean(values[index]?.objects.length && !values[index].refs.size),
        describeQueryRisk: (index) => describe(queryRisk(values[index], called), called, 'EXPRESSION'),
        describeRecordFields: (index) => describe(recordFields(values[index], called, index === 1), called, 'EXPRESSION'),
        describeProperty(index, key) {
          const value = values[index];
          if (!value?.objects.some((id) => called.objects.get(id)?.has(key))) {
            return null;
          }
          return describe(getProperty(value, key, called), called, 'EXPRESSION');
        }
      });
      const result = invoke(path, values, called);
      if (called !== state) {
        join(state, state, called);
      }
      return result;
    }
    if (path.isTemplateLiteral()) {
      const parts = path.get('expressions').map((expression) => flatten(visit(expression, state), state));
      const result = merge(parts, 'TEMPLATE_LITERAL');
      const fact = getHtmlTextTemplateFact(path.node, parts[0]);
      return fact ? addSafety(result, fact) : result;
    }
    const value = walkChildren(path, state);
    const kind = expressionKind(path.node);
    if (STRING_OPERATIONS.has(kind)) {
      return merge([flatten(value, state)], kind);
    }
    const { safety, ...uncertain } = value;
    return uncertain;
  }

  function visit(path, state) {
    if (!path?.node) {
      return EMPTY;
    }
    const result = evaluate(path, state);
    const sourceId = sourceIdsByNode.get(path.node);
    const value = sourceId ? merge([result, reference(sourceId)]) : result;
    if (path.isExpression()) {
      const descriptor = describe(value, state, expressionKind(path.node));
      descriptors.set(path.node, descriptor);
      onExpression(state.frame.file, path.node, descriptor);
    }
    return value;
  }

  function inspectPrototypeWrite(path, state) {
    const write = identifyPrototypeWrite(path);
    if (write) {
      inspectSink(path, write.inputs, (input) =>
        descriptors.get(input.node) ?? describe(EMPTY, state, expressionKind(input.node)), {});
    }
  }

  function invoke(call, values, state) {
    const { file, functionId, stack } = state.frame;
    const id = resolveCall(call, file);
    const target = functions.get(id);
    const record = { callerFunctionId: functionId, calleeFunctionId: target?.id ?? null, file, line: call.node.loc.start.line,
      column: call.node.loc.start.column + 1 };
    const transform = getSafetyTransform(call, getApiProvenance(file, call.node));
    if (transform) {
      const inputs = transform.inputs ? transform.inputs.map((index) => values[index] ?? EMPTY) : values;
      const value = merge(inputs.map((input) => flatten(input, state)));
      onCall(file, call.node, { ...record, status: 'safety-transform', safety: [transform.fact] });
      const { safety, ...transformed } = value;
      return addSafety(transformed, transform.fact);
    }
    if (!target) {
      onCall(file, call.node, { ...record, status: 'unresolved' });
      return { ...EMPTY, unknownReturn: true };
    }
    const fn = target.path;
    if (fn.node.async || fn.node.generator || fn.node.params.some(({ type }) => type !== 'Identifier')) {
      onCall(file, call.node, { ...record, status: 'unsupported' });
      return { ...EMPTY, unknownReturn: true };
    }
    const body = fn.get('body');
    if (!constantSummaries.has(id)) {
      const statements = body.isBlockStatement() ? body.get('body') : [];
      const expression = body.isBlockStatement()
        ? (statements.length === 1 && statements[0].isReturnStatement() ? statements[0].node.argument : null)
        : body.node;
      constantSummaries.set(id, expressionKind(expression) === 'CONSTANT');
    }
    if (constantSummaries.get(id)) {
      onCall(file, call.node, { ...record, status: 'constant-summary' });
      return EMPTY;
    }
    const reason = stack.includes(id) ? 'recursion' :
      stack.length >= MAX_CALL_DEPTH ? 'depth' :
        callContexts >= MAX_CALL_CONTEXTS ? 'contexts' : null;
    if (reason) {
      onCall(file, call.node, { ...record, status: 'bounded', reason });
      onLimit(file, reason);
      return { ...EMPTY, unknownReturn: true };
    }
    const callSite = { ...record, contextId: `call_${++callContexts}` };
    const local = fork(state);
    if (target.file !== file && fileStates.has(target.file)) {
      Object.assign(local, mergeStates(fileStates.get(target.file), local));
    }
    local.frame = {
      file: target.file, functionId: id, stack: [...stack, id], callSite,
      parameterIds: new Map(), returns: []
    };
    local.weakWrites = false;
    local.terminated = false;
    fn.get('params').forEach((parameter, index) => {
      const binding = parameter.scope.getBinding(parameter.node.name);
      const value = values[index] ?? EMPTY;
      const parameterId = addVariable(parameter.node.name, target.file, parameter.node, null, 'PARAMETER', callSite);
      local.frame.parameterIds.set(binding, parameterId);
      local.bindings.set(binding, writeDefinition(value, local, parameter.node.name, parameter.node, parameterId,
        'PARAMETER', 'EXPRESSION', parameterId));
    });
    const parameterIds = [...local.frame.parameterIds.values()];
    const result = visit(body, local);
    if (!body.isBlockStatement()) {
      local.frame.returns.push({ value: result, objects: local.objects });
    }
    let returnedObjects = new Map();
    let unresolvedObjectEffects = false;
    function collectReturnedObject(object, objects, collected) {
      if (collected.has(object)) {
        return true;
      }
      const fields = objects.get(object);
      if (state.objects.has(object)) {
        return state.objects.get(object) === fields;
      }
      if (!fields) {
        return false;
      }
      collected.set(object, fields);
      return [...fields.values()].every((field) =>
        field.objects.every((child) => collectReturnedObject(child, objects, collected)));
    }
    const returns = local.frame.returns.map(({ value, objects }) => ({
      ...value,
      objects: value.objects.filter((object) => {
        const collected = new Map();
        if (!collectReturnedObject(object, objects, collected)) {
          unresolvedObjectEffects = true;
          return false;
        }
        returnedObjects = mergeStates(
          { bindings: new Map(), objects: returnedObjects }, { bindings: new Map(), objects: collected }
        ).objects;
        return true;
      })
    }));
    for (const [object, fields] of returnedObjects) {
      state.objects.set(object, fields);
    }
    onCall(file, call.node, {
      ...callSite, status: 'resolved', parameterIds,
      ...(unresolvedObjectEffects ? { returnStatus: 'unresolved-object-effects' } : {})
    });
    return merge(returns);
  }

  for (const { path, file } of programs) {
    const state = { bindings: new Map(), objects: new Map(),
      frame: { file, functionId: null, stack: [], returns: [] } };
    fileStates.set(file, state);
    visit(path, state);
  }
  for (const { path, file, id } of functions.values()) {
    const state = fork(fileStates.get(file));
    state.terminated = false;
    state.frame = { file, functionId: id, stack: [id], returns: [] };
    visit(path.get('body'), state);
    for (const [object, fields] of state.objects) {
      if (!fileStates.get(file).objects.has(object)) {
        fileStates.get(file).objects.set(object, fields);
      }
    }
  }
}

module.exports = { analyzeLocalFlow };
