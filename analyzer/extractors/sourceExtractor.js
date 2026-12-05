const traverse = require('@babel/traverse').default;

const HTTP_INPUT_CONTAINERS = new Set(['query', 'body', 'params', 'headers', 'cookies']);
const EXPRESS_CONTAINERS = new Set([...HTTP_INPUT_CONTAINERS, 'signedCookies']);
const UPLOAD_FIELDS = new Set(['fieldname', 'originalname', 'mimetype', 'encoding', 'size']);
const sourceContexts = new WeakMap();

function formatSourceId(index) {
  return `source_${String(index).padStart(3, '0')}`;
}

function isMemberAccess(node) {
  return node?.type === 'MemberExpression' || node?.type === 'OptionalMemberExpression';
}

function getStaticPropertyName(member) {
  if (!member?.computed && member?.property.type === 'Identifier') {
    return member.property.name;
  }

  if (member?.computed && member.property.type === 'StringLiteral') {
    return member.property.value;
  }
  if (member?.computed && member.property.type === 'NumericLiteral' && Number.isSafeInteger(member.property.value)) {
    return String(member.property.value);
  }

  if (
    member?.computed &&
    member.property.type === 'TemplateLiteral' &&
    member.property.expressions.length === 0
  ) {
    return member.property.quasis[0].value.cooked;
  }

  return null;
}

function patternKey(property) {
  if (!property.computed && property.key.type === 'Identifier') {
    return property.key.name;
  }
  return property.key.type === 'StringLiteral' ? property.key.value : null;
}

function resolveRequest(path, requests, seen = new Set()) {
  if (!path?.node || seen.size >= 32) {
    return null;
  }
  if (isMemberAccess(path.node)) {
    const key = getStaticPropertyName(path.node);
    const origin = key && resolveRequest(path.get('object'), requests, seen);
    return origin ? { ...origin, parts: [...origin.parts, key] } : null;
  }
  if (!path.isIdentifier()) {
    return null;
  }
  const binding = path.scope.getBinding(path.node.name);
  if (binding && (!binding.constant || seen.has(binding))) {
    return null;
  }
  const registration = requests.get(binding?.scope.path.node);
  if (binding && registration?.parameter === binding.identifier) {
    return { name: path.node.name, parts: [], trust: 'express', registeredRouteIds: [...registration.routeIds] };
  }
  if (binding?.path.isVariableDeclarator() && binding.path.node.start < path.node.start) {
    const declaration = binding.path;
    const origin = resolveRequest(declaration.get('init'), requests, new Set([...seen, binding]));
    if (origin?.trust !== 'express') {
      return null;
    }
    const id = declaration.node.id;
    const property = id.type === 'ObjectPattern' && id.properties.find((entry) =>
      entry.type === 'ObjectProperty' && entry.value === binding.identifier);
    const key = property && patternKey(property);
    if (id.type !== 'Identifier' && !key) {
      return null;
    }
    const parts = key ? [...origin.parts, key] : origin.parts;
    return parts.length <= 1 ? { ...origin, parts } : null;
  }
  // Keep the pre-existing compatibility heuristic separate from Express provenance.
  if (path.node.name === 'req' && (!binding || binding.kind === 'param') &&
      !path.findParent((parent) => requests.has(parent.node))) {
    return { name: 'req', parts: [], trust: 'legacy-unverified', registeredRouteIds: [] };
  }
  return null;
}

function isInput(origin) {
  if (!origin) {
    return false;
  }
  const { parts, trust } = origin;
  const [category, field, indexOrField, fileField] = parts;
  if (trust === 'legacy-unverified') {
    return parts.length === 2 && HTTP_INPUT_CONTAINERS.has(category);
  }
  if (category === 'file') {
    return parts.length === 2 && UPLOAD_FIELDS.has(field);
  }
  if (category === 'files') {
    return (parts.length === 3 && /^\d+$/.test(field) && UPLOAD_FIELDS.has(indexOrField)) ||
      (parts.length === 4 && /^\d+$/.test(indexOrField) && UPLOAD_FIELDS.has(fileField));
  }
  return parts.length === 2 && EXPRESS_CONTAINERS.has(category);
}

function displayInput({ name, parts }, computed) {
  return parts.reduce((expression, part, index) =>
    ((computed && index === parts.length - 1) || !/^[$A-Z_a-z][$\w]*$/.test(part))
      ? `${expression}[${JSON.stringify(part)}]`
      : `${expression}.${part}`, name);
}

function isStandaloneBodyRead(path) {
  const parent = path.parentPath;
  return !(isMemberAccess(parent.node) && parent.node.object === path.node) &&
    !(parent.isVariableDeclarator() && parent.node.init === path.node) &&
    !((parent.isCallExpression() || parent.isOptionalCallExpression() || parent.isNewExpression()) &&
      parent.node.callee === path.node);
}

function getContainingFunctionNode(nodePath) {
  return nodePath.findParent((parentPath) => parentPath.isFunction())?.node ?? null;
}

function getSourceContext(source) {
  return sourceContexts.get(source) ?? null;
}

function extractSources(parsedFile, startIndex = 1, requests = new Map()) {
  if (!parsedFile?.ast) {
    return [];
  }

  const sources = [];
  const seen = new WeakSet();

  function addSource(location, origin, expression, targetBinding = null, declarator = null) {
    if (seen.has(location.node)) {
      return;
    }
    seen.add(location.node);
    const source = {
      id: formatSourceId(startIndex + sources.length),
      type: 'HTTP_INPUT',
      expression,
      file: parsedFile.file,
      line: location.node.loc?.start.line ?? null
    };
    const category = origin.parts[0];
    sourceContexts.set(source, {
      functionNode: getContainingFunctionNode(location),
      node: location.node,
      targetBinding,
      declarator,
      details: {
        category,
        propertyPath: origin.parts.slice(1),
        trust: origin.trust,
        registeredRouteIds: origin.registeredRouteIds,
        requiresMiddleware: ['body', 'cookies', 'signedCookies', 'file', 'files'].includes(category)
      }
    });
    sources.push(source);
  }

  function destructure(pattern, origin, declaration) {
    for (const property of pattern.get('properties')) {
      if (!property.isObjectProperty()) {
        continue;
      }
      const key = patternKey(property.node);
      if (!key) {
        continue;
      }
      const next = { ...origin, parts: [...origin.parts, key] };
      const value = property.get('value');
      if (value.isObjectPattern()) {
        destructure(value, next, declaration);
      } else if (value.isIdentifier() && isInput(next)) {
        const binding = value.scope.getBinding(value.node.name);
        if (binding) {
          addSource(property, next, displayInput(next, property.node.computed), binding, declaration.node);
        }
      }
    }
  }

  traverse(parsedFile.ast, {
    'MemberExpression|OptionalMemberExpression'(member) {
      const parent = member.parentPath;
      if ((parent.isAssignmentExpression({ operator: '=' }) && parent.node.left === member.node) ||
          ((parent.isCallExpression() || parent.isOptionalCallExpression() || parent.isNewExpression()) &&
            parent.node.callee === member.node)) {
        return;
      }
      const origin = resolveRequest(member, requests);
      if (origin?.trust === 'express' && origin.parts.length === 1 && origin.parts[0] === 'body' &&
          isStandaloneBodyRead(member)) {
        addSource(member, origin, displayInput(origin, false));
        return;
      }
      if (isInput(origin) && (origin.trust !== 'legacy-unverified' || member.node.property.type !== 'NumericLiteral')) {
        const expression = origin.trust === 'legacy-unverified'
          ? (member.node.computed ? `req.${origin.parts[0]}[${JSON.stringify(origin.parts[1])}]` : `req.${origin.parts.join('.')}`)
          : displayInput(origin, member.node.computed);
        addSource(member, origin, expression);
      }
    },
    ReferencedIdentifier(reference) {
      if (requests.size === 0 || !isStandaloneBodyRead(reference)) {
        return;
      }
      const origin = resolveRequest(reference, requests);
      if (origin?.trust === 'express' && origin.parts.length === 1 && origin.parts[0] === 'body') {
        addSource(reference, origin, displayInput(origin, false));
      }
    },
    VariableDeclarator(declaration) {
      const id = declaration.get('id');
      if (!id.isObjectPattern()) {
        return;
      }
      const origin = resolveRequest(declaration.get('init'), requests);
      if (origin?.trust === 'express') {
        destructure(id, origin, declaration);
      }
    },
    'CallExpression|OptionalCallExpression'(call) {
      const callee = call.get('callee');
      if (!isMemberAccess(callee.node)) {
        return;
      }
      const method = getStaticPropertyName(callee.node);
      const [header] = call.node.arguments;
      if (!['get', 'header'].includes(method) || call.node.arguments.length !== 1 ||
          header?.type !== 'StringLiteral' || !header.value.trim()) {
        return;
      }
      const origin = resolveRequest(callee.get('object'), requests);
      if (origin?.trust === 'express' && origin.parts.length === 0) {
        const value = header.value.toLowerCase();
        addSource(call, { ...origin, parts: ['headers', value] },
          `${origin.name}.${method}(${JSON.stringify(value)})`);
      }
    }
  });

  return sources;
}

function extractSourcesFromParsedFiles(parsedFiles) {
  const sources = [];

  for (const parsedFile of parsedFiles) {
    sources.push(...extractSources(parsedFile, sources.length + 1));
  }

  return sources;
}

module.exports = {
  extractSources,
  extractSourcesFromParsedFiles,
  getSourceContext
};
