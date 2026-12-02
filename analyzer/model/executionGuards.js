function memberName(path) {
  if (!path?.isMemberExpression()) {
    return null;
  }
  const property = path.get('property');
  return path.node.computed ? (property.isStringLiteral() ? property.node.value : null)
    : (property.isIdentifier() ? property.node.name : null);
}

function developmentOnly(call) {
  for (let current = call; current.parentPath && !current.parentPath.isFunction(); current = current.parentPath) {
    const branch = current.parentPath;
    if (!branch.isIfStatement() || current.key !== 'consequent') {
      continue;
    }
    const test = branch.get('test');
    if (!test.isBinaryExpression({ operator: '===' })) {
      continue;
    }
    const [left, right] = [test.get('left'), test.get('right')];
    const environment = right.isStringLiteral({ value: 'development' }) ? left :
      left.isStringLiteral({ value: 'development' }) ? right : null;
    if (memberName(environment) === 'NODE_ENV') {
      const env = environment.get('object');
      if (memberName(env) === 'env') {
        const process = env.get('object');
        if (process.isIdentifier({ name: 'process' }) && !process.scope.getBinding('process')) {
          return true;
        }
      }
    }
  }
  return false;
}

module.exports = { developmentOnly };
