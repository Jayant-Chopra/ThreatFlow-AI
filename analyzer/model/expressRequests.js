const traverse = require('@babel/traverse').default;

function isExpressReceiver(receiver, getOrigin, seen = new Set()) {
  if (!receiver?.node || seen.size >= 32) {
    return false;
  }
  if (receiver.isIdentifier()) {
    const binding = receiver.scope.getBinding(receiver.node.name);
    if (!binding?.constant || !binding.path.isVariableDeclarator() || seen.has(binding) ||
        binding.path.node.start >= receiver.node.start) {
      return false;
    }
    return isExpressReceiver(binding.path.get('init'), getOrigin, new Set([...seen, binding]));
  }
  if (!receiver.isCallExpression()) {
    return false;
  }
  const origin = getOrigin(receiver.node);
  if (origin?.kind !== 'package' || origin.module !== 'express') {
    return false;
  }
  const [first, second] = origin.memberPath;
  const length = origin.memberPath.length;
  return (length === 0 && origin.importForm === 'require') ||
    (length === 1 && (first === 'default' || first === 'Router')) ||
    (length === 2 && first === 'default' && second === 'Router');
}

function findExpressRequests(parsedFiles, getApiProvenance, routesByNode, functionsById, functionIdsByBinding) {
  const requests = new Map();
  for (const parsedFile of parsedFiles) {
    if (!parsedFile?.ast) {
      continue;
    }
    const { file, ast } = parsedFile;
    const getOrigin = (node) => getApiProvenance(file, node);
    traverse(ast, {
      CallExpression(call) {
        const callee = call.get('callee');
        if (!callee.isMemberExpression() || callee.node.computed) {
          return;
        }
        const route = routesByNode.get(call.node);
        const isMiddleware = callee.get('property').isIdentifier({ name: 'use' });
        if ((!route && !isMiddleware) || !isExpressReceiver(callee.get('object'), getOrigin)) {
          return;
        }
        const callbacks = route ? call.get('arguments').slice(1) : call.get('arguments');
        for (const callback of callbacks) {
          const binding = callback.isIdentifier() ? callback.scope.getBinding(callback.node.name) : null;
          const functionId = (binding?.constant ? functionIdsByBinding.get(binding) : undefined)
            ?? getOrigin(callback.node)?.functionId;
          const node = callback.isFunction() ? callback.node : functionsById.get(functionId);
          const params = node?.params;
          const defaultIndex = params?.findIndex(({ type }) => type === 'AssignmentPattern' || type === 'RestElement');
          const arity = defaultIndex >= 0 ? defaultIndex : params?.length;
          const requestIndex = arity === 4 ? 1 : 0;
          if (!params || arity > 4 || params[requestIndex]?.type !== 'Identifier') {
            continue;
          }
          const record = requests.get(node) ?? {
            parameter: params[requestIndex],
            responseParameter: params[requestIndex + 1],
            routeIds: new Set()
          };
          if (route) {
            record.routeIds.add(route.id);
          }
          requests.set(node, record);
        }
      }
    });
  }
  return requests;
}

function isExpressParameter(value, requests, getOrigin, field, seen = new Set()) {
  if (!value.isIdentifier() || seen.size >= 32) {
    return false;
  }
  const binding = value.scope.getBinding(value.node.name);
  if (!binding?.constant || seen.has(binding) ||
      (field === 'responseParameter' && getOrigin(value.node)?.reason === 'cyclic-or-mutated-binding')) {
    return false;
  }
  if (requests.get(binding.scope.path.node)?.[field] === binding.identifier) {
    return true;
  }
  return binding.path.isVariableDeclarator() && binding.path.node.start < value.node.start &&
    isExpressParameter(binding.path.get('init'), requests, getOrigin, field, new Set([...seen, binding]));
}

const isExpressResponse = (value, requests, getOrigin) => isExpressParameter(value, requests, getOrigin, 'responseParameter');
const isExpressRequest = (value, requests, getOrigin) => isExpressParameter(value, requests, getOrigin, 'parameter');

module.exports = { findExpressRequests, isExpressReceiver, isExpressRequest, isExpressResponse };
