const traverse = require('@babel/traverse').default;
const { isExpressResponse } = require('./expressRequests');
const { developmentOnly } = require('./executionGuards');
const { assignedValue, literalValue, staticObject } = require('./staticOptions');

const ERROR_FIELDS = new Set(['stack', 'message', 'code', 'errno', 'sql', 'sqlMessage', 'detail', 'constraint', 'syscall', 'path']);
const ERROR_CONSTRUCTORS = new Set(['Error', 'TypeError', 'RangeError', 'SyntaxError', 'ReferenceError', 'URIError', 'EvalError']);

function memberName(path) {
  if (!path?.isMemberExpression()) {
    return null;
  }
  const property = path.get('property');
  return path.node.computed ? (property.isStringLiteral() ? property.node.value : null)
    : (property.isIdentifier() ? property.node.name : null);
}

function errorBinding(binding, owner, requests) {
  if (!binding?.constant || binding.path.getFunctionParent()?.node !== owner && binding.scope.path.node !== owner) {
    return false;
  }
  if (binding.path.isCatchClause() && binding.path.node.param === binding.identifier) {
    return true;
  }
  return owner?.params.length === 4 && requests.get(owner)?.parameter === owner.params[1] &&
    binding.identifier === owner.params[0];
}

function resolvesError(input, owner, requests, depth = 0) {
  if (!input?.isIdentifier() || depth >= 16) {
    return false;
  }
  const binding = input.scope.getBinding(input.node.name);
  return errorBinding(binding, owner, requests) ||
    resolvesError(assignedValue(binding, input), owner, requests, depth + 1);
}

function exposedFields(input, owner, requests, getOrigin, depth = 0) {
  if (!input?.node || depth >= 16) {
    return [];
  }
  const descend = (child) => exposedFields(child, owner, requests, getOrigin, depth + 1);
  const field = memberName(input);
  if (field && ERROR_FIELDS.has(field) && resolvesError(input.get('object'), owner, requests)) {
    return [field];
  }
  if (field) {
    const properties = staticObject(input.get('object'));
    return descend(properties?.get(field));
  }
  if (input.isIdentifier()) {
    if (getOrigin(input.node)?.reason === 'cyclic-or-mutated-binding') {
      const binding = input.scope.getBinding(input.node.name);
      const value = assignedValue(binding, input);
      return value && !value.isObjectExpression() ? descend(value) : [];
    }
    return descend(assignedValue(input.scope.getBinding(input.node.name), input));
  }
  if (input.isObjectExpression()) {
    return input.get('properties').flatMap((property) =>
      property.isObjectProperty() ? descend(property.get('value')) : []);
  }
  if (input.isArrayExpression()) {
    return input.get('elements').flatMap(descend);
  }
  if (input.isTemplateLiteral()) {
    return input.get('expressions').flatMap(descend);
  }
  if (input.isBinaryExpression({ operator: '+' })) {
    return [...descend(input.get('left')), ...descend(input.get('right'))];
  }
  if (input.isConditionalExpression()) {
    return [...descend(input.get('consequent')), ...descend(input.get('alternate'))];
  }
  return [];
}

function responseOwner(receiver, requests, getOrigin) {
  if (isExpressResponse(receiver, requests, getOrigin)) {
    return true;
  }
  const method = receiver.isCallExpression() ? receiver.get('callee') : null;
  return memberName(method) === 'status' && receiver.node.arguments.length === 1 &&
    receiver.get('arguments')[0].isNumericLiteral() &&
    getOrigin(method.node)?.reason !== 'cyclic-or-mutated-binding' &&
    isExpressResponse(method.get('object'), requests, getOrigin);
}

function collectErrorExposure(parsedFiles, requests, getApiProvenance, getFunctionId) {
  const sites = [];
  const sensitiveValues = new Set();
  function rememberMessage(input) {
    const value = literalValue(input);
    if (typeof value === 'string' && value) {
      sensitiveValues.add(value);
    }
  }
  for (const { ast, file } of parsedFiles) {
    if (!ast) continue;
    const getOrigin = (node) => getApiProvenance(file, node);
    traverse(ast, {
      ThrowStatement(path) { rememberMessage(path.get('argument')); },
      NewExpression(path) {
        const callee = path.get('callee');
        if (callee.isIdentifier() && ERROR_CONSTRUCTORS.has(callee.node.name) && !callee.scope.getBinding(callee.node.name)) {
          rememberMessage(path.get('arguments')[0]);
        }
      },
      CallExpression(call) {
        const callee = call.get('callee');
        const method = memberName(callee);
        if (!['json', 'send'].includes(method) || call.node.arguments.length !== 1 ||
            getOrigin(callee.node)?.reason === 'cyclic-or-mutated-binding' ||
            !responseOwner(callee.get('object'), requests, getOrigin) || developmentOnly(call)) {
          return;
        }
        const owner = call.getFunctionParent()?.node;
        const fields = [...new Set(exposedFields(call.get('arguments')[0], owner, requests, getOrigin))].sort();
        if (fields.length) {
          sites.push({
            file, line: call.node.loc.start.line, column: call.node.loc.start.column + 1, functionId: getFunctionId(owner),
            evidence: `Verified Express response.${method} includes internal error fields (${fields.join(', ')}). Error values are omitted.`
          });
        }
      }
    });
  }
  return { sites, sensitiveValues };
}

module.exports = { collectErrorExposure };
