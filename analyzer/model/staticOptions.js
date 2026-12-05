function resolveConstant(input, uniqueUse = false) {
  let value = input;
  for (let depth = 0; value?.isIdentifier() && depth < 16; depth++) {
    const binding = value.scope.getBinding(value.node.name);
    if (binding?.kind !== 'const' || !binding.constant || !binding.path.isVariableDeclarator() ||
        binding.path.node.end > value.node.start || (uniqueUse && binding.referencePaths.length !== 1)) {
      return null;
    }
    value = binding.path.get('init');
  }
  return value;
}

function staticObject(input) {
  if (!input) {
    return new Map();
  }
  const resolved = resolveConstant(input, true);
  if (!resolved?.isObjectExpression()) {
    return null;
  }
  const options = new Map();
  for (const property of resolved.get('properties')) {
    if (!property.isObjectProperty()) {
      return null;
    }
    const { key, computed } = property.node;
    const name = key.type === 'StringLiteral' ? key.value : !computed && key.type === 'Identifier' ? key.name : null;
    if (!name || name === '__proto__' || options.has(name)) {
      return null;
    }
    options.set(name, property.get('value'));
  }
  return options;
}

function literalValue(path) {
  const value = resolveConstant(path);
  if (value?.isStringLiteral() || value?.isBooleanLiteral()) {
    return value.node.value;
  }
  if (value?.isTemplateLiteral() && value.node.expressions.length === 0) {
    return value.node.quasis[0].value.cooked;
  }
  return undefined;
}

function assignedValue(binding, use) {
  if (!binding?.path.isVariableDeclarator() || binding.path.node.end > use.node.start) {
    return null;
  }
  if (binding.constant) {
    return binding.path.get('init');
  }
  const [write] = binding.constantViolations;
  const statement = write?.parentPath;
  const useStatement = use.getStatementParent();
  if (binding.constantViolations.length !== 1 || !write.isAssignmentExpression({ operator: '=' }) ||
      !write.get('left').isIdentifier({ name: use.node.name }) || !statement?.isExpressionStatement() ||
      statement.parentPath.node !== useStatement?.parentPath.node || write.node.end > use.node.start) {
    return null;
  }
  return write.get('right');
}

module.exports = { assignedValue, literalValue, resolveConstant, staticObject };
