function safetyFact(kind, context, guarantee) {
  return { kind, context, guarantee };
}

const factKey = ({ kind, context, guarantee }) => `${kind}/${context}/${guarantee}`;

function commonSafety(values) {
  const first = values[0]?.safety ?? [];
  return first.filter((fact) => values.every(({ safety }) => safety?.some((other) => factKey(other) === factKey(fact))));
}

function addSafety(value, fact) {
  return { ...value, safety: [...new Map([...(value.safety ?? []), fact].map((entry) => [factKey(entry), entry])).values()] };
}

function getHtmlTextTemplateFact(node, value) {
  if (node.expressions.length !== 1 || !value.safety?.some(({ kind, context, guarantee }) =>
    kind === 'encoding' && context === 'html-text' && guarantee === 'escaped-html-text')) {
    return null;
  }
  const [opening, closing] = node.quasis.map(({ value: { cooked } }) => cooked);
  const tag = /^<(p|div|span|strong|em)>$/.exec(opening)?.[1];
  return tag && closing === `</${tag}>`
    ? safetyFact('encoding', 'html-text', 'encoded-html-text-wrapper') : null;
}

function isGlobal(path, name) {
  return path.isIdentifier({ name }) && !path.scope.getBinding(name);
}

function importedMember(origin, module, members) {
  return origin?.kind === 'builtin' && origin.module === module &&
    origin.memberPath.filter((name, index) => index !== 0 || name !== 'default').join('.') === members;
}

function getSafetyTransform(call, origin) {
  if (call.node.arguments.some(({ type }) => type === 'SpreadElement')) {
    return null;
  }
  const callee = call.get('callee');
  if (call.isNewExpression() && call.node.arguments.length >= 1 && call.node.arguments.length <= 2 &&
      (isGlobal(callee, 'URL') || importedMember(origin, 'url', 'URL'))) {
    return { fact: safetyFact('parsing', 'outbound-destination', 'parsed-url'), inputs: null };
  }
  if (!call.isCallExpression()) {
    return null;
  }
  if (origin?.kind === 'package' && origin.module === 'escape-html' &&
      (origin.memberPath.join('.') === 'default' ||
       (origin.importForm === 'require' && origin.memberPath.length === 0))) {
    return { fact: safetyFact('encoding', 'html-text', 'escaped-html-text'), inputs: [0] };
  }
  if (isGlobal(callee, 'encodeURIComponent')) {
    return { fact: safetyFact('encoding', 'url-component', 'percent-encoded-component'), inputs: [0] };
  }
  for (const [name, type] of [['Number', 'number'], ['String', 'string'], ['Boolean', 'boolean']]) {
    if (isGlobal(callee, name)) {
      return { fact: safetyFact('conversion', 'nosql-scalar', type), inputs: [0] };
    }
  }
  if (['resolve', 'normalize', 'join'].some((method) =>
    importedMember(origin, 'path', method) || importedMember(origin, 'path', `posix.${method}`) ||
    importedMember(origin, 'path/posix', method))) {
    return { fact: safetyFact('normalization', 'filesystem-path', 'normalized-path'), inputs: null };
  }
  return null;
}

function posixMethod(path, getOrigin, method) {
  const origin = getOrigin(path.node);
  return importedMember(origin, 'path', `posix.${method}`) || importedMember(origin, 'path/posix', method);
}

function containedBinding(test, getOrigin) {
  if (!test.isLogicalExpression({ operator: '&&' })) {
    return null;
  }
  const checks = [test.get('left'), test.get('right')];
  if (!checks.every((check) => check.isUnaryExpression({ operator: '!' }) && check.get('argument').isCallExpression())) {
    return null;
  }
  const calls = checks.map((check) => check.get('argument'));
  const absolute = calls.find((call) => posixMethod(call, getOrigin, 'isAbsolute'));
  const prefix = calls.find((call) => call !== absolute);
  if (!absolute || absolute.node.arguments.length !== 1 || prefix.node.arguments.length !== 1 ||
      !prefix.get('callee').isMemberExpression() || prefix.node.callee.computed ||
      prefix.node.callee.property.name !== 'startsWith' || !prefix.get('arguments')[0].isStringLiteral({ value: '..' })) {
    return null;
  }
  const relative = absolute.get('arguments')[0];
  const prefixReceiver = prefix.get('callee.object');
  if (!relative.isIdentifier() || !prefixReceiver.isIdentifier({ name: relative.node.name })) {
    return null;
  }
  const binding = relative.scope.getBinding(relative.node.name);
  if (!binding?.constant || !binding.path.isVariableDeclarator() ||
      binding !== prefixReceiver.scope.getBinding(prefixReceiver.node.name) ||
      binding.path.node.start >= test.node.start) {
    return null;
  }
  const init = binding.path.get('init');
  if (!init.isCallExpression() || !posixMethod(init, getOrigin, 'relative') || init.node.arguments.length !== 2) {
    return null;
  }
  const [root, destination] = init.get('arguments');
  if (!root.isStringLiteral() || !/^\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(root.node.value) ||
      !destination.isIdentifier()) {
    return null;
  }
  const target = destination.scope.getBinding(destination.node.name);
  if (!target?.constant || !target.path.isVariableDeclarator() || target.path.node.start >= binding.path.node.start) {
    return null;
  }
  const resolved = target.path.get('init');
  return resolved.isCallExpression() && posixMethod(resolved, getOrigin, 'resolve') ? target : null;
}

function destinationFacts(literal) {
  if (/^\/(?!\/)[A-Za-z0-9_/-]*$/.test(literal)) {
    return [safetyFact('validation', 'redirect-destination', 'exact-relative-literal')];
  }
  try {
    const url = new URL(literal);
    if (/^https:\/\//.test(literal) && url.protocol === 'https:' && url.hostname && !url.username &&
        !url.password && !/[\\\s]/.test(literal)) {
      return ['redirect-destination', 'outbound-destination'].map((context) =>
        safetyFact('validation', context, 'exact-https-literal'));
    }
  } catch {
    // An unrecognized literal makes no destination guarantee.
  }
  return [];
}

function isLinuxGuard(test) {
  if (!test.isBinaryExpression({ operator: '===' })) {
    return false;
  }
  const left = test.get('left');
  return test.get('right').isStringLiteral({ value: 'linux' }) &&
    left.isMemberExpression() && !left.node.computed && left.node.property.name === 'platform' &&
    isGlobal(left.get('object'), 'process');
}

function getGuardFacts(test, getOrigin, truthy = true) {
  if (test.isUnaryExpression({ operator: '!' })) {
    return getGuardFacts(test.get('argument'), getOrigin, !truthy);
  }
  if (test.isLogicalExpression({ operator: '&&' }) && truthy) {
    const target = containedBinding(test, getOrigin);
    const guardedPath = containedBinding(test.get('left'), getOrigin);
    return [
      ...(target ? [{ binding: target, fact: safetyFact('validation', 'filesystem-path', 'lexical-posix-containment') }] : []),
      ...(guardedPath && isLinuxGuard(test.get('right'))
        ? [{ binding: guardedPath, fact: safetyFact('validation', 'filesystem-path', 'linux-lexical-containment') }]
        : []),
      // The right side may replace a value checked on the left.
      ...getGuardFacts(test.get('right'), getOrigin)
    ];
  }
  if (!truthy) {
    return [];
  }
  let value;
  let facts = [];
  if (test.isCallExpression() && test.node.arguments.length === 1) {
    const callee = test.get('callee');
    if (callee.isMemberExpression() && !callee.node.computed && callee.node.property.name === 'isInteger' &&
        isGlobal(callee.get('object'), 'Number')) {
      [value] = test.get('arguments');
      facts = [safetyFact('validation', 'nosql-scalar', 'integer')];
    }
  } else if (test.isBinaryExpression({ operator: '===' })) {
    const left = test.get('left');
    const right = test.get('right');
    const literal = left.isStringLiteral() ? left : right;
    value = literal === left ? right : left;
    if (literal.isStringLiteral()) {
      if (value.isUnaryExpression({ operator: 'typeof' }) &&
          ['string', 'number', 'boolean'].includes(literal.node.value)) {
        value = value.get('argument');
        facts = [safetyFact('validation', 'nosql-scalar', literal.node.value)];
      } else {
        facts = destinationFacts(literal.node.value);
      }
    }
  }
  const binding = value?.isIdentifier() ? value.scope.getBinding(value.node.name) : null;
  return binding ? facts.map((fact) => ({ binding, fact })) : [];
}

module.exports = { addSafety, commonSafety, getGuardFacts, getHtmlTextTemplateFact, getSafetyTransform, safetyFact };
