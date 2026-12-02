const traverse = require('@babel/traverse').default;
const { isExpressResponse } = require('./expressRequests');
const { isSensitiveCookieName } = require('./cookieConfiguration');
const { getNodeCryptoMethod } = require('./cryptoProvenance');
const { jwtMethod } = require('./jwtVerification');
const { resolveLocalCall } = require('./localCalls');
const { assignedValue, literalValue, staticObject } = require('./staticOptions');

const AUTH_CONTEXTS = [
  [/(?:^|\/)(?:login|auth|token|session)\/?$/i, new Set(['token', 'authToken', 'accessToken', 'refreshToken', 'sessionId'])],
  [/(?:^|\/)(?:reset-password|password-reset)\/?$/i, new Set(['token', 'resetToken', 'passwordResetToken'])],
  [/(?:^|\/)(?:verify|verification)\/?$/i, new Set(['code', 'verificationCode', 'otp'])]
];

function memberName(path) {
  if (!path?.isMemberExpression()) return null;
  const key = path.get('property');
  return path.node.computed ? (key.isStringLiteral() ? key.node.value : null) :
    (key.isIdentifier() ? key.node.name : null);
}

function isGlobal(path, name) {
  return path.isIdentifier({ name }) && !path.scope.getBinding(name);
}

function returnedValue(fn) {
  if (fn.node.async || fn.node.generator || fn.node.params.some(({ type }) => type !== 'Identifier')) return null;
  const body = fn.get('body');
  if (!body.isBlockStatement()) return body;
  const statements = body.get('body');
  const last = statements.at(-1);
  return last?.isReturnStatement() && statements.slice(0, -1).every((statement) => statement.isVariableDeclaration())
    ? last.get('argument') : null;
}

function usesMathRandom(input, frame, resolveCall, depth = 0) {
  if (!input?.node || depth >= 24 || frame.budget.remaining <= 0) return false;
  frame.budget.remaining--;
  const descend = (child) => usesMathRandom(child, frame, resolveCall, depth + 1);
  if (input.isIdentifier()) {
    const binding = input.scope.getBinding(input.node.name);
    const supplied = frame.parameters.get(binding?.identifier);
    return supplied && binding.constant
      ? usesMathRandom(supplied.value, supplied.frame, resolveCall, depth + 1)
      : descend(assignedValue(binding, input));
  }
  if (input.isMemberExpression()) {
    return descend(staticObject(input.get('object'))?.get(memberName(input)));
  }
  if (input.isTemplateLiteral()) {
    return input.get('expressions').some(descend);
  }
  if (input.isBinaryExpression() && ['+', '*'].includes(input.node.operator)) {
    const [left, right] = [input.get('left'), input.get('right')];
    return !(input.node.operator === '*' && [left, right].some((path) => path.isNumericLiteral({ value: 0 }))) &&
      [left, right].some(descend);
  }
  if (input.isConditionalExpression()) {
    return [input.get('consequent'), input.get('alternate')].some(descend);
  }
  if (!input.isCallExpression()) return false;
  const callee = input.get('callee');
  const args = input.get('arguments');
  if (args.some((arg) => arg.isSpreadElement())) return false;
  const method = memberName(callee);
  if (method && isGlobal(callee.get('object'), 'Math')) {
    return method === 'random' || (['floor', 'ceil', 'round', 'trunc'].includes(method) && descend(args[0]));
  }
  if (isGlobal(callee, 'String') || (method === 'from' && isGlobal(callee.get('object'), 'Buffer'))) {
    return descend(args[0]);
  }
  if (['toString', 'padStart', 'padEnd'].includes(method)) {
    return descend(callee.get('object'));
  }
  const target = resolveCall(input, frame.file);
  if (!target || frame.stack.includes(target.fn.node) || frame.stack.length >= 4) return false;
  const returned = returnedValue(target.fn);
  const parameters = new Map(target.fn.node.params.map((param, index) => [param, { value: args[index], frame }]));
  return usesMathRandom(returned, {
    file: target.file, parameters, stack: [...frame.stack, target.fn.node], budget: frame.budget
  },
    resolveCall, depth + 1);
}

function collectRandomnessUsage(parsedFiles, requests, routes, getOrigin, functionIdsByBinding, functionIdsByNode) {
  const sites = [];
  if (!requests.size && !getOrigin.hasModuleCall('package', 'jsonwebtoken') &&
      !getOrigin.hasModuleCall('builtin', 'crypto')) {
    return sites;
  }
  const functions = new Map();
  const paths = new Map(routes.map(({ id, path }) => [id, path]));
  const parsed = parsedFiles.filter((file) => file?.ast);
  for (const { ast, file } of parsed) {
    traverse(ast, {
      Function(fn) { functions.set(functionIdsByNode.get(fn.node), { fn, file }); }
    });
  }
  const resolveCall = (call, file) => {
    const id = resolveLocalCall(call, file, getOrigin, functionIdsByBinding, functionIdsByNode);
    return id ? functions.get(id) : null;
  };
  for (const { ast, file } of parsed) {
    traverse(ast, {
      CallExpression(call) {
        const args = call.get('arguments');
        if (args.some((arg) => arg.isSpreadElement())) return;
        const origin = getOrigin(file, call.node);
        const callee = call.get('callee');
        const method = memberName(callee);
        const owner = call.getFunctionParent()?.node;
        const check = (input) => usesMathRandom(input,
          { file, parameters: new Map(), stack: [], budget: { remaining: 512 } }, resolveCall);
        let use;
        if (jwtMethod(origin) === 'sign' && check(args[1])) {
          use = 'a jsonwebtoken signing key';
        } else if (getNodeCryptoMethod(origin) === 'createCipheriv' && check(args[2])) {
          use = 'a Node crypto initialization vector';
        } else if (['cookie', 'json'].includes(method) && origin?.reason !== 'cyclic-or-mutated-binding' &&
            isExpressResponse(callee.get('object'), requests, (node) => getOrigin(file, node))) {
          if (method === 'cookie' && isSensitiveCookieName(literalValue(args[0])) && check(args[1])) {
            use = 'a verified Express authentication or session cookie';
          }
          if (method === 'json') {
            const body = staticObject(args[0]);
            const routes = requests.get(owner)?.routeIds ?? [];
            const names = [...routes].map((routeId) => paths.get(routeId)).filter(Boolean);
            const matches = AUTH_CONTEXTS.some(([pattern, fields]) =>
              names.some((name) => pattern.test(name)) && [...fields].some((field) => check(body?.get(field))));
            if (matches) use = 'a token or verification field in a recognized Express authentication endpoint';
          }
        }
        if (use) {
          sites.push({
            file, line: call.node.loc.start.line, column: call.node.loc.start.column + 1,
            functionId: functionIdsByNode.get(owner),
            evidence: `A value derived from global Math.random reaches ${use}. Generated values are omitted.`
          });
        }
      }
    });
  }
  return sites;
}

module.exports = { collectRandomnessUsage };
