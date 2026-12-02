const traverse = require('@babel/traverse').default;
const { isExpressRequest } = require('./expressRequests');
const { literalValue, resolveConstant, staticObject } = require('./staticOptions');

const AUTH_FIELDS = new Set(['auth', 'user', 'identity', 'principal']);
const ROLE_FIELDS = new Set(['role', 'isAdmin', 'authorized']);

function jwtMethod(origin) {
  if (origin?.kind !== 'package' || origin.module !== 'jsonwebtoken') {
    return null;
  }
  const members = origin.memberPath.filter((name, index) => index !== 0 || name !== 'default');
  return members.length === 1 ? members[0] : null;
}

function memberName(path) {
  if (!path.isMemberExpression()) return null;
  const property = path.get('property');
  return path.node.computed ? (property.isStringLiteral() ? property.node.value : null)
    : (property.isIdentifier() ? property.node.name : null);
}

function isDecoded(expression, getOrigin, owner) {
  let current = expression;
  for (let depth = 0; current?.node && depth < 16; depth++) {
    const value = resolveConstant(current);
    if (!value?.node || value.getFunctionParent()?.node !== owner) return false;
    if (value.isCallExpression()) {
      return jwtMethod(getOrigin(value.node)) === 'decode' &&
        value.node.arguments.length > 0 && !value.node.arguments.some(({ type }) => type === 'SpreadElement');
    }
    if (getOrigin(value.node)?.reason === 'cyclic-or-mutated-binding') return false;
    current = memberName(value) ? value.get('object') : null;
  }
  return false;
}

function positiveClaim(test, getOrigin, owner) {
  const input = test.isBinaryExpression({ operator: '===' }) &&
    (test.get('right').isStringLiteral() || test.get('right').isBooleanLiteral({ value: true }))
    ? test.get('left') : test;
  return ROLE_FIELDS.has(memberName(input)) && isDecoded(input, getOrigin, owner);
}

function invokesContinuation(statement, continuation) {
  const statements = statement.isBlockStatement() ? statement.get('body') : [statement];
  if (statements.length !== 1) return false;
  const [body] = statements;
  const call = body.isReturnStatement() ? body.get('argument') :
    body.isExpressionStatement() ? body.get('expression') : null;
  if (!call?.isCallExpression() || call.node.arguments.length) return false;
  const callee = call.get('callee');
  return callee.isIdentifier() && callee.scope.getBinding(callee.node.name)?.identifier === continuation;
}

function allowsUnsigned(args) {
  if (args.length < 3) return false;
  const key = args[1];
  const absent = resolveConstant(key)?.isNullLiteral() ||
    (key.isIdentifier({ name: 'undefined' }) && !key.scope.getBinding('undefined'));
  if (!absent) return false;
  const options = staticObject(args[2]);
  const algorithms = resolveConstant(options?.get('algorithms'), true);
  if (!algorithms?.isArrayExpression()) return false;
  const names = algorithms.get('elements').map(literalValue);
  return names.every((name) => typeof name === 'string') && names.includes('none');
}

function collectJwtVerification(parsedFiles, requests, getApiProvenance, getFunctionId) {
  const sites = [];
  const sensitiveValues = new Set();
  for (const { ast, file } of parsedFiles) {
    if (!ast || !getApiProvenance.hasModuleCall('package', 'jsonwebtoken', file)) continue;
    const getOrigin = (node) => getApiProvenance(file, node);
    function record(path, evidence) {
      sites.push({
        file, line: path.node.loc.start.line, column: path.node.loc.start.column + 1,
        functionId: getFunctionId(path.getFunctionParent()?.node), evidence
      });
    }
    traverse(ast, {
      CallExpression(call) {
        const method = jwtMethod(getOrigin(call.node));
        if (method !== 'decode' && method !== 'verify') return;
        const args = call.get('arguments');
        if (args.some((argument) => argument.isSpreadElement())) return;
        const token = literalValue(args[0]);
        if (typeof token === 'string' && token) sensitiveValues.add(token);
        if (method === 'verify' && allowsUnsigned(args)) {
          record(call, 'Verified jsonwebtoken.verify configuration explicitly permits unsigned JWTs without a verification key.');
        }
      },
      AssignmentExpression(path) {
        if (path.node.operator !== '=') return;
        const left = path.get('left');
        const owner = path.getFunctionParent()?.node;
        if (AUTH_FIELDS.has(memberName(left)) && isExpressRequest(left.get('object'), requests, getOrigin) &&
            isDecoded(path.get('right'), getOrigin, owner)) {
          record(path, 'Claims from jsonwebtoken.decode populate a verified Express request identity field without using verified claims.');
        }
      },
      IfStatement(path) {
        const owner = path.getFunctionParent()?.node;
        const request = requests.get(owner)?.parameter;
        const continuation = request && owner.params[owner.params.indexOf(request) + 2];
        if (continuation?.type === 'Identifier' && positiveClaim(path.get('test'), getOrigin, owner) &&
            invokesContinuation(path.get('consequent'), continuation)) {
          record(path, 'An Express continuation is gated on a role or authorization claim from jsonwebtoken.decode.');
        }
      }
    });
  }
  return { sites, sensitiveValues };
}

module.exports = { collectJwtVerification, jwtMethod };
