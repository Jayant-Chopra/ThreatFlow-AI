const { isBuiltin } = require('node:module');
const path = require('node:path').posix;
const traverse = require('@babel/traverse').default;

const unresolved = (reason, extra = {}) => ({ kind: 'unresolved', reason, ...extra });

function projectPath(file) {
  return typeof file === 'string' && !file.includes('\\') && !file.includes(':') &&
    !file.split('/').some((part) => !part || part === '.' || part === '..');
}

function staticKey(node, computed) {
  if (!computed && node?.type === 'Identifier') {
    return node.name;
  }
  return node?.type === 'StringLiteral' ? node.value : null;
}

function moduleOrigin(file, specifier, files) {
  if (/^\.\.?($|\/)/.test(specifier)) {
    const base = path.normalize(path.join(path.dirname(file), specifier));
    const candidates = base === '.' ? ['index.js'] :
      [base, `${base}.js`, path.join(base, 'index.js')];
    const resolvedFile = candidates.find((candidate) => projectPath(candidate) && files.has(candidate));
    return resolvedFile
      ? { kind: 'local-module', specifier, module: resolvedFile, resolvedFile, memberPath: [] }
      : unresolved('outside-or-unavailable-local-module', { specifier });
  }
  if (isBuiltin(specifier)) {
    const unprefixed = specifier.replace(/^node:/, '');
    return { kind: 'builtin', specifier, module: isBuiltin(unprefixed) ? unprefixed : specifier, memberPath: [] };
  }
  if (/^(?:@[\w.-]+\/)?[\w][\w./-]*$/.test(specifier) && !specifier.split('/').includes('..')) {
    return { kind: 'package', specifier, module: specifier, memberPath: [] };
  }
  return unresolved('unsupported-module-specifier', { specifier });
}

function withMember(origin, member) {
  if (origin.kind === 'unresolved') {
    return origin;
  }
  if (member === null) {
    return unresolved('dynamic-member');
  }
  return { ...origin, memberPath: [...(origin.memberPath ?? []), member] };
}

function hasMemberWrite(binding) {
  return binding.referencePaths.some((reference) => {
    let value = reference;
    while ((value.parentPath?.isMemberExpression() || value.parentPath?.isOptionalMemberExpression()) &&
           value.parentPath.node.object === value.node) {
      value = value.parentPath;
    }
    const parent = value.parentPath;
    return value !== reference && (
      (parent?.isAssignmentExpression() && parent.node.left === value.node) ||
      parent?.isUpdateExpression() || (parent?.isUnaryExpression({ operator: 'delete' }))
    );
  });
}

function bindingInitializer(binding, reference) {
  const declaration = binding.path;
  if (binding.constant) {
    return declaration.node.start < reference.node.start ? declaration.get('init') : null;
  }
  const [write] = binding.constantViolations;
  const statement = write?.parentPath;
  const use = reference.getStatementParent();
  if (binding.constantViolations.length === 1 && write.isAssignmentExpression({ operator: '=' }) &&
      write.get('left').isIdentifier() && declaration.node.start < write.node.start &&
      statement.isExpressionStatement() && statement.parentPath === use?.parentPath &&
      (statement.parentPath.isProgram() || statement.parentPath.isBlockStatement()) &&
      statement.node.end <= use.node.start) {
    return write.get('right');
  }
  return null;
}

function createResolver(file, files) {
  const memberWrites = new WeakMap();
  function resolve(expression, seen = new Set()) {
    if (!expression?.node) {
      return unresolved('missing-expression');
    }
    if (expression.isIdentifier()) {
      const binding = expression.scope.getBinding(expression.node.name);
      if (!binding) {
        return unresolved('unbound-identifier');
      }
      if (!memberWrites.has(binding)) {
        memberWrites.set(binding, hasMemberWrite(binding));
      }
      if (seen.has(binding) || memberWrites.get(binding)) {
        return unresolved('cyclic-or-mutated-binding');
      }
      if (seen.size >= 64) {
        return unresolved('alias-depth-limit');
      }
      const declaration = binding.path;
      if (declaration.isImportSpecifier() || declaration.isImportDefaultSpecifier() || declaration.isImportNamespaceSpecifier()) {
        if (!binding.constant) {
          return unresolved('reassigned-import');
        }
        const origin = {
          ...moduleOrigin(file, declaration.parentPath.node.source.value, files),
          importForm: declaration.isImportNamespaceSpecifier() ? 'namespace' : 'esm'
        };
        if (declaration.isImportNamespaceSpecifier()) {
          return origin;
        }
        return withMember(origin, declaration.isImportDefaultSpecifier() ? 'default' : staticKey(declaration.node.imported, false));
      }
      if (!declaration.isVariableDeclarator()) {
        return { kind: 'local-binding', name: expression.node.name, memberPath: [] };
      }
      const init = bindingInitializer(binding, expression);
      if (!init?.node) {
        return unresolved('unknown-binding-value');
      }
      const origin = resolve(init, new Set([...seen, binding]));
      if (declaration.get('id').isIdentifier()) {
        return origin;
      }
      const pattern = declaration.node.id;
      const property = pattern.type === 'ObjectPattern' && pattern.properties.find((entry) =>
        entry.type === 'ObjectProperty' && entry.value === binding.identifier);
      return property ? withMember(origin, staticKey(property.key, property.computed)) : unresolved('unsupported-binding-pattern');
    }
    if (expression.isMemberExpression() || expression.isOptionalMemberExpression()) {
      return withMember(resolve(expression.get('object'), seen), staticKey(expression.node.property, expression.node.computed));
    }
    if (expression.isCallExpression() && expression.get('callee').isIdentifier({ name: 'require' }) &&
        !expression.scope.getBinding('require')) {
      const [specifier] = expression.node.arguments;
      return expression.node.arguments.length === 1 && specifier.type === 'StringLiteral'
        ? { ...moduleOrigin(file, specifier.value, files), importForm: 'require' }
        : unresolved('dynamic-require');
    }
    if (expression.isImportExpression() || (expression.isCallExpression() && expression.get('callee').isImport())) {
      return unresolved('dynamic-import');
    }
    if (expression.isFunction() || expression.isObjectExpression() || expression.isLiteral()) {
      return { kind: 'local-binding', memberPath: [] };
    }
    return unresolved('unsupported-expression');
  }
  return resolve;
}

function exportFunctionId(value, functionIdsByBinding, functionIdsByNode) {
  if (value.isIdentifier() || (value.isFunctionDeclaration() && value.node.id)) {
    const binding = value.scope.getBinding(value.node.name ?? value.node.id.name);
    return binding?.constant ? functionIdsByBinding.get(binding) : undefined;
  }
  return functionIdsByNode.get(value.node);
}

function collectExports(ast, functionIdsByBinding, functionIdsByNode) {
  const exports = new Map();
  let replacedCommonJsExports = false;
  let ambiguousCommonJsExports = false;
  function record(name, value) {
    if (name !== null) {
      exports.set(name, exports.has(name) ? null : exportFunctionId(value, functionIdsByBinding, functionIdsByNode) ?? null);
    }
  }

  traverse(ast, {
    ExportDefaultDeclaration(exportPath) {
      record('default', exportPath.get('declaration'));
    },
    ExportNamedDeclaration(exportPath) {
      if (exportPath.node.source) {
        return;
      }
      const declaration = exportPath.get('declaration');
      if (declaration.isFunctionDeclaration()) {
        record(declaration.node.id.name, declaration);
      }
      if (declaration.isVariableDeclaration()) {
        for (const variable of declaration.get('declarations')) {
          if (variable.get('id').isIdentifier()) {
            record(variable.node.id.name, variable.get('id'));
          }
        }
      }
      for (const specifier of exportPath.get('specifiers')) {
        if (specifier.isExportSpecifier()) {
          record(staticKey(specifier.node.exported, false), specifier.get('local'));
        }
      }
    },
    AssignmentExpression(assignment) {
      if (ast.program.sourceType === 'module') {
        return;
      }
      const left = assignment.node.left;
      if (left.type !== 'MemberExpression') {
        return;
      }
      const isModuleExports = (node) => node?.type === 'MemberExpression' &&
        node.object.type === 'Identifier' && node.object.name === 'module' &&
        !assignment.scope.getBinding('module') && staticKey(node.property, node.computed) === 'exports';
      const replacesExports = isModuleExports(left);
      const writesMember = isModuleExports(left.object) ||
        (!replacedCommonJsExports && left.object.type === 'Identifier' && left.object.name === 'exports' &&
         !assignment.scope.getBinding('exports'));
      if (!replacesExports && !writesMember) {
        return;
      }
      if (assignment.node.operator !== '=' || !assignment.parentPath.isExpressionStatement() ||
          !assignment.parentPath.parentPath.isProgram()) {
        ambiguousCommonJsExports = true;
        return;
      }
      const value = assignment.get('right');
      if (replacesExports) {
        exports.clear();
        replacedCommonJsExports = true;
        if (value.isObjectExpression()) {
          for (const property of value.get('properties')) {
            const name = staticKey(property.node.key, property.node.computed);
            if (name === null) {
              ambiguousCommonJsExports = true;
              continue;
            }
            if (property.isObjectProperty()) {
              record(name, property.get('value'));
            } else if (property.isObjectMethod()) {
              record(name, property);
            }
          }
        } else {
          record('', value);
        }
      } else {
        const name = staticKey(left.property, left.computed);
        if (name === null) {
          ambiguousCommonJsExports = true;
        } else {
          record(name, value);
        }
      }
    }
  });
  return ambiguousCommonJsExports ? new Map() : exports;
}

function buildModuleProvenance(parsedFiles, functionIdsByBinding, functionIdsByNode) {
  const files = new Map(parsedFiles.filter((record) => record?.ast && projectPath(record.file) && record.file.endsWith('.js'))
    .map(({ file, ast }) => [file, ast]));
  const exportsByFile = new Map([...files].map(([file, ast]) =>
    [file, collectExports(ast, functionIdsByBinding, functionIdsByNode)]));
  const byFile = new Map();
  const callModulesByFile = new Map();
  const projectCallModules = new Set();
  const key = (node) => `${node.type}:${node.start}:${node.end}`;
  for (const [file, ast] of files) {
    const records = new Map();
    const callModules = new Set();
    const resolve = createResolver(file, files);
    function record(expression, origin) {
      const member = origin.memberPath;
      const functionId = origin.kind === 'local-module' && member.length <= 1
        ? exportsByFile.get(origin.resolvedFile)?.get(member[0] ?? '') ?? null
        : null;
      records.set(key(expression.node), Object.freeze({
        ...origin,
        ...(member ? { memberPath: Object.freeze(member) } : {}),
        functionId
      }));
    }
    traverse(ast, {
      'ReferencedIdentifier|MemberExpression|OptionalMemberExpression'(expression) {
        record(expression, resolve(expression));
      },
      'CallExpression|OptionalCallExpression|NewExpression|ImportExpression'(expression) {
        const callee = expression.get('callee');
        if (expression.isImportExpression() || callee.isImport() ||
            (callee.isIdentifier({ name: 'require' }) && !callee.scope.getBinding('require'))) {
          record(expression, resolve(expression));
        } else {
          const origin = resolve(callee);
          record(expression, origin);
          if (origin.kind === 'builtin' || origin.kind === 'package') {
            const moduleKey = `${origin.kind}:${origin.module}`;
            callModules.add(moduleKey);
            projectCallModules.add(moduleKey);
          }
        }
      }
    });
    byFile.set(file, records);
    callModulesByFile.set(file, callModules);
  }
  const getProvenance = (file, node) => node ? byFile.get(file)?.get(key(node)) ?? null : null;
  getProvenance.hasModuleCall = (kind, module, file) =>
    (file === undefined ? projectCallModules : callModulesByFile.get(file))?.has(`${kind}:${module}`) ?? false;
  return getProvenance;
}

module.exports = { buildModuleProvenance };
