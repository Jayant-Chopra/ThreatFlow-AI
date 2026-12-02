const { literalValue, resolveConstant } = require('./staticOptions');

function memberName(path) {
  if (!path.isMemberExpression()) return null;
  const property = path.get('property');
  return path.node.computed ? literalValue(property) : property.node.name;
}

function isGlobalObject(path) {
  return path.isIdentifier({ name: 'Object' }) && !path.scope.getBinding('Object');
}

function isSharedPrototype(path) {
  const target = resolveConstant(path);
  return target?.isMemberExpression() && memberName(target) === 'prototype' &&
    isGlobalObject(target.get('object'));
}

function isDynamicKey(path) {
  return path.node && literalValue(path) === undefined && !path.isNumericLiteral() && !path.isNullLiteral() &&
    !isFixedByGuard(path);
}

function isFixedByGuard(key) {
  if (!key.isIdentifier()) return false;
  const binding = key.scope.getBinding(key.node.name);
  if (!binding?.constant) return false;
  for (let path = key; path.parentPath && !path.isFunction(); path = path.parentPath) {
    if (path.key !== 'consequent' || !path.parentPath.isIfStatement()) continue;
    const test = path.parentPath.get('test');
    if (!test.isBinaryExpression({ operator: '===' })) continue;
    const [left, right] = [test.get('left'), test.get('right')];
    const matches = (candidate) => candidate.isIdentifier({ name: key.node.name }) &&
      candidate.scope.getBinding(candidate.node.name) === binding;
    if ((matches(left) && typeof literalValue(right) === 'string') ||
        (matches(right) && typeof literalValue(left) === 'string')) return true;
  }
  return false;
}

function identifyPrototypeWrite(path) {
  if (path.isAssignmentExpression({ operator: '=' })) {
    const target = path.get('left');
    if (target.isMemberExpression() && target.node.computed && isSharedPrototype(target.get('object')) &&
        isDynamicKey(target.get('property'))) {
      return { method: 'computed property assignment', inputs: [target.get('property')] };
    }
  }
  if (path.isCallExpression()) {
    const callee = path.get('callee');
    const [target, source] = path.get('arguments');
    if (memberName(callee) === 'assign' && isGlobalObject(callee.get('object')) &&
        path.node.arguments.length === 2 && target?.node && isSharedPrototype(target) && source?.isObjectExpression()) {
      const inputs = source.get('properties').filter((property) => property.isObjectProperty() &&
        property.node.computed && isDynamicKey(property.get('key'))).map((property) => property.get('key'));
      if (inputs.length) return { method: 'Object.assign', inputs };
    }
  }
  return null;
}

module.exports = { identifyPrototypeWrite };
