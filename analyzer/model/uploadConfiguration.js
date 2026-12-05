const traverse = require('@babel/traverse').default;
const { isExpressReceiver } = require('./expressRequests');
const { literalValue, resolveConstant, staticObject } = require('./staticOptions');

function multerMember(origin, member) {
  if (origin?.kind !== 'package' || origin.module !== 'multer') return false;
  const parts = origin.memberPath[0] === 'default' ? origin.memberPath.slice(1) : origin.memberPath;
  return member ? parts.length === 1 && parts[0] === member : parts.length === 0 && origin.importForm !== 'namespace';
}

function storageMode(options, getOrigin) {
  if (!options.has('storage')) {
    if (!options.has('dest')) return 'memory';
    const destination = literalValue(options.get('dest'));
    return typeof destination === 'string' && destination.length ? 'disk' : null;
  }
  if (options.has('dest')) return null;
  const storage = resolveConstant(options.get('storage'), true);
  if (!storage?.isCallExpression()) return null;
  const origin = getOrigin(storage.node);
  const args = storage.get('arguments');
  if (multerMember(origin, 'memoryStorage') && args.length === 0) return 'memory';
  if (!multerMember(origin, 'diskStorage') || args.length > 1) return null;
  const config = staticObject(args[0]);
  if (!config || [...config.keys()].some((key) => key !== 'destination')) return null;
  const destination = literalValue(config.get('destination'));
  return !config.has('destination') || (typeof destination === 'string' && destination.length) ? 'disk' : null;
}

function unconditionalAcceptance(filter) {
  const resolved = resolveConstant(filter, true);
  const callback = filter.isIdentifier() && filter.scope.getBinding(filter.node.name);
  const fn = callback?.constant && callback.path.isFunctionDeclaration() && callback.referencePaths.length === 1
    ? callback.path : resolved;
  if (!fn?.isFunction() || fn.node.async || fn.node.generator) return false;
  const params = fn.get('params');
  if (params.length !== 3 || !params.every((param) => param.isIdentifier())) return false;
  const done = params[2];
  const binding = done.scope.getBinding(done.node.name);
  if (!binding?.constant || binding.referencePaths.length !== 1) return false;
  let body = fn.get('body');
  if (body.isBlockStatement()) {
    const statements = body.get('body');
    if (statements.length !== 1 || !(statements[0].isReturnStatement() || statements[0].isExpressionStatement())) return false;
    body = statements[0].get(statements[0].isReturnStatement() ? 'argument' : 'expression');
  }
  if (!body.isCallExpression() || !body.get('callee').isIdentifier({ name: done.node.name }) ||
      body.get('callee').scope.getBinding(done.node.name) !== binding) return false;
  const args = body.get('arguments');
  return args.length === 2 && args[0].isNullLiteral() && literalValue(args[1]) === true;
}

function middlewareConfig(argument, getOrigin) {
  const middleware = resolveConstant(argument);
  if (!middleware?.isCallExpression()) return null;
  const method = middleware.get('callee');
  if (!method.isMemberExpression() || method.node.computed) return null;
  const name = method.node.property.name;
  const args = middleware.get('arguments');
  const field = literalValue(args[0]);
  const count = resolveConstant(args[1]);
  if (!(name === 'any' && args.length === 0) &&
      !(['single', 'array'].includes(name) && typeof field === 'string' && field.length &&
        (args.length === 1 || (name === 'array' && args.length === 2 && count?.isNumericLiteral() &&
          Number.isInteger(count.node.value) && count.node.value > 0)))) return null;
  const factory = resolveConstant(method.get('object'), true);
  if (!factory?.isCallExpression() || !multerMember(getOrigin(factory.node))) return null;
  const configuration = factory.get('arguments');
  if (configuration.length > 1) return null;
  const options = staticObject(configuration[0]);
  if (!options || [...options.keys()].some((key) => !['dest', 'storage', 'fileFilter', 'limits'].includes(key))) return null;
  const storage = storageMode(options, getOrigin);
  const limits = staticObject(options.get('limits'));
  if (!storage || !limits) return null;
  const size = resolveConstant(limits.get('fileSize'));
  const files = resolveConstant(limits.get('files'));
  const bounded = (value) => value?.isNumericLiteral() && Number.isSafeInteger(value.node.value) && value.node.value >= 0;
  if ([['fileSize', size], ['files', files]].some(([key, value]) => limits.has(key) && !bounded(value))) return null;
  if ([...limits.keys()].some((key) => key !== 'fileSize' && key !== 'files')) return null;
  if (size?.node.value === 0 || files?.node.value === 0) return null;
  const filter = options.get('fileFilter');
  const acceptance = !filter ? 'default' : unconditionalAcceptance(filter) ? 'permissive' : null;
  return { middleware: middleware.node, configurationLine: factory.node.loc.start.line, storage, acceptance,
    sizeLimited: bounded(size), countLimited: name === 'single' || bounded(count) || bounded(files) };
}

function collectUploadConfiguration(parsedFiles, routesByNode, getApiProvenance) {
  const sites = [];
  for (const { ast, file } of parsedFiles) {
    if (!ast || !getApiProvenance.hasModuleCall('package', 'multer', file)) continue;
    const getOrigin = (node) => getApiProvenance(file, node);
    traverse(ast, {
      CallExpression(call) {
        const route = routesByNode.get(call.node);
        if (!route?.path || !isExpressReceiver(call.get('callee.object'), getOrigin)) return;
        const seen = new Set();
        for (const argument of call.get('arguments').slice(1)) {
          const config = middlewareConfig(argument, getOrigin);
          if (config?.storage !== 'disk' || !config.acceptance || seen.has(config.middleware)) continue;
          seen.add(config.middleware);
          const { line, column } = argument.node.loc.start;
          const filter = config.acceptance === 'default' ? 'default acceptance' : 'an unconditional accept callback';
          const limits = config.sizeLimited || config.countLimited
            ? ' Visible size or count limits do not restrict accepted file types.' : '';
          sites.push({
            file, line, column: column + 1, routeIds: [route.id],
            evidence: `Multer configuration at line ${config.configurationLine} uses ${filter} and writes accepted uploads to disk before downstream handlers.${limits}`
          });
        }
      }
    });
  }
  return sites;
}

module.exports = { collectUploadConfiguration };
