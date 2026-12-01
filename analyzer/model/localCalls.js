function staticName(node, computed) {
  if (!computed && node?.type === 'Identifier') {
    return node.name;
  }
  return node?.type === 'StringLiteral' ? node.value : null;
}

function initializer(reference, seen) {
  if (!reference.isIdentifier() || seen.size >= 32) {
    return null;
  }
  const binding = reference.scope.getBinding(reference.node.name);
  if (!binding?.constant || seen.has(binding) || !binding.path.isVariableDeclarator() ||
      binding.path.node.start >= reference.node.start) {
    return null;
  }
  return { path: binding.path.get('init'), seen: new Set([...seen, binding]) };
}

function resolveObject(reference, getOrigin, seen = new Set()) {
  if (!reference.node || getOrigin(reference.node)?.reason === 'cyclic-or-mutated-binding') {
    return null;
  }
  if (reference.isObjectExpression()) {
    return reference;
  }
  const init = initializer(reference, seen);
  const binding = init && reference.scope.getBinding(reference.node.name);
  if (!binding || binding.referencePaths.some((use) =>
    !use.parentPath.isMemberExpression() || use.parentPath.node.object !== use.node)) {
    return null;
  }
  return init.path.isObjectExpression() ? init.path : null;
}

function resolveCallee(reference, getOrigin, functionIdsByBinding, functionIdsByNode, seen = new Set()) {
  if (!reference.node) {
    return null;
  }
  if (reference.isFunctionExpression() || reference.isArrowFunctionExpression()) {
    return functionIdsByNode.get(reference.node) ?? null;
  }
  const origin = getOrigin(reference.node);
  if (origin?.functionId) {
    return origin.functionId;
  }
  if (reference.isIdentifier()) {
    const binding = reference.scope.getBinding(reference.node.name);
    if (binding?.constant && binding.path.isFunctionDeclaration()) {
      return functionIdsByBinding.get(binding) ?? null;
    }
    if (binding?.constant && binding.path.isFunctionExpression() &&
        binding.path.node.id?.name === reference.node.name) {
      return functionIdsByNode.get(binding.path.node) ?? null;
    }
    const init = initializer(reference, seen);
    return init ? resolveCallee(init.path, getOrigin, functionIdsByBinding, functionIdsByNode, init.seen) : null;
  }
  if (!reference.isMemberExpression()) {
    return null;
  }
  const member = staticName(reference.node.property, reference.node.computed);
  const object = member !== null && resolveObject(reference.get('object'), getOrigin);
  if (!object) {
    return null;
  }
  let match = null;
  for (const property of object.get('properties')) {
    const key = staticName(property.node.key, property.node.computed);
    if (key === null || (key === member && match)) {
      return null;
    }
    if (key === member) {
      match = property;
    }
  }
  if (match?.isObjectMethod({ kind: 'method' })) {
    return functionIdsByNode.get(match.node) ?? null;
  }
  return match?.isObjectProperty()
    ? resolveCallee(match.get('value'), getOrigin, functionIdsByBinding, functionIdsByNode, seen)
    : null;
}

function resolveLocalCall(call, file, getApiProvenance, functionIdsByBinding, functionIdsByNode) {
  if (!call.isCallExpression() || call.node.arguments.some(({ type }) => type === 'SpreadElement')) {
    return null;
  }
  return resolveCallee(call.get('callee'), (node) => getApiProvenance(file, node), functionIdsByBinding, functionIdsByNode);
}

module.exports = { resolveLocalCall };
