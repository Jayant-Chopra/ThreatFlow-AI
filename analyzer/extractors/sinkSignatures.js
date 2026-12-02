const { isExpressResponse } = require('../model/expressRequests');
const { usesFunctionReconstructionSchema } = require('../model/deserializationOptions');

const SQL_DRIVERS = new Set(['mysql', 'mysql2', 'mysql2/promise', 'pg']);
const PROCESS_METHODS = new Set(['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync']);
const FILE_METHODS = new Set(['readFile', 'readFileSync', 'writeFile', 'writeFileSync', 'createReadStream', 'unlink', 'rename']);
const PROMISE_FILE_METHODS = new Set(['readFile', 'writeFile', 'unlink', 'rename']);
const DOCUMENT_METHODS = new Set(['find', 'findOne', 'findOneAndUpdate', 'updateOne', 'deleteOne']);
const MODEL_UPDATE_METHODS = new Set(['updateOne', 'findOneAndUpdate']);
const CALLS = new Set(['CallExpression', 'OptionalCallExpression', 'NewExpression']);

function staticMember(node) {
  if (!node.computed && node.property?.type === 'Identifier') {
    return node.property.name;
  }
  return node.property?.type === 'StringLiteral' ? node.property.value : null;
}

function role(index, name, relevant = true, propertyPath = []) {
  return { index, role: name, propertyPath, relevant };
}

function signature(type, category, api, method, roles, details = {}) {
  return { type, categories: [category], api, method, roles, ...details };
}

// Exclude objects whose effective property value is ambiguous.
function propertyValue(expression, name) {
  if (!expression?.isObjectExpression()) {
    return null;
  }
  let match = null;
  for (const property of expression.get('properties')) {
    if (property.isSpreadElement() || (property.node.computed && property.node.key.type !== 'StringLiteral')) {
      return null;
    }
    if ((property.node.key?.name ?? property.node.key?.value) === name) {
      if (match || !property.isObjectProperty()) {
        return null;
      }
      match = property.get('value');
    }
  }
  return match;
}

function getRoleExpression(args, { index, propertyPath }) {
  let value = args[index];
  for (const name of propertyPath) {
    value = propertyValue(value, name);
  }
  return value?.node && !value.isSpreadElement() ? value : null;
}

function withInstance(origin, instance) {
  return { ...origin, instance };
}

function resolveInstance(value, getOrigin, seen = new Set()) {
  if (!value?.node || seen.size >= 32) {
    return null;
  }
  if (value.isAwaitExpression()) {
    return resolveInstance(value.get('argument'), getOrigin, seen);
  }
  if (value.isIdentifier()) {
    const binding = value.scope.getBinding(value.node.name);
    if (!binding?.constant || !binding.path.isVariableDeclarator() || seen.has(binding) ||
        binding.path.node.start >= value.node.start || getOrigin(value.node)?.reason === 'cyclic-or-mutated-binding') {
      return null;
    }
    return resolveInstance(binding.path.get('init'), getOrigin, new Set([...seen, binding]));
  }
  if (!CALLS.has(value.node.type)) {
    return null;
  }
  const origin = getOrigin(value.node);
  const member = origin?.memberPath?.filter((part, index) => index !== 0 || part !== 'default') ?? [];
  const [method] = member;
  if (origin?.kind === 'package' && member.length === 1) {
    if (SQL_DRIVERS.has(origin.module) &&
        (origin.module === 'pg'
          ? value.isNewExpression() && ['Client', 'Pool'].includes(method)
          : value.isCallExpression() && ['createConnection', 'createPool'].includes(method))) {
      return withInstance(origin, 'sql-client');
    }
    if (origin.module === 'mongodb' && method === 'MongoClient' && value.isNewExpression()) {
      return withInstance(origin, 'mongo-client');
    }
    if (origin.module === 'mongoose' && method === 'model' && value.isCallExpression()) {
      return withInstance(origin, 'mongoose-model');
    }
  }
  const callee = value.get('callee');
  if (value.isCallExpression() && callee.isMemberExpression()) {
    const methodName = staticMember(callee.node);
    if (methodName === 'db' || methodName === 'collection') {
      const receiver = resolveInstance(callee.get('object'), getOrigin, seen);
      if (methodName === 'db' && receiver?.instance === 'mongo-client') {
        return withInstance(receiver, 'mongo-db');
      }
      if (methodName === 'collection' && receiver?.instance === 'mongo-db') {
        return withInstance(receiver, 'mongo-collection');
      }
    }
  }
  return null;
}

function hasSqlParameterBinding(args, module) {
  if (args.some((argument) => argument.isSpreadElement())) {
    return false;
  }
  const postgres = module === 'pg';
  const object = args[0]?.isObjectExpression();
  const template = object ? propertyValue(args[0], postgres ? 'text' : 'sql') : args[0];
  const values = object ? propertyValue(args[0], 'values') : args[1];
  if (!values?.isArrayExpression() || values.node.elements.length === 0 ||
      values.node.elements.some((element) => !element || element.type === 'SpreadElement') ||
      (object && args[1] && !args[1].isFunction())) {
    return false;
  }
  const query = template?.isStringLiteral() ? template.node.value
    : template?.isTemplateLiteral() && template.node.expressions.length === 0
      ? template.node.quasis[0].value.cooked : null;
  // Avoid counting markers inside SQL strings, quoted identifiers, or comments.
  if (!query || /['"`#;]|--|\/\*|\*\//.test(query)) {
    return false;
  }
  const count = values.node.elements.length;
  if (!postgres) {
    return !query.includes('??') && (query.match(/\?/g) ?? []).length === count;
  }
  const indexes = new Set([...query.matchAll(/\$([1-9][0-9]*)\b/g)].map((match) => Number(match[1])));
  return !query.replace(/\$[1-9][0-9]*\b/g, '').includes('$') &&
    indexes.size === count && [...indexes].every((index) => index <= count);
}

function sqlSignature(api, method, args) {
  const postgres = api.module === 'pg';
  const object = args[0]?.isObjectExpression();
  const text = object ? (postgres ? ['text'] : ['sql']) : [];
  const roles = [role(0, 'query-text', true, text)];
  if (object) {
    roles.push(role(0, 'bound-values', false, ['values']));
  }
  if (args[1] && !args[1].isFunction()) {
    roles.push(role(1, 'bound-values', false));
  }
  return signature('DATABASE', 'SQL_INJECTION', api, method, roles);
}

function processSignature(api, method, args) {
  if (method === 'exec' || method === 'execSync') {
    return signature('COMMAND_EXECUTION', 'COMMAND_INJECTION', api, method,
      [role(0, 'shell-command'), role(1, 'options', false)], { shellMode: 'shell' });
  }
  const argsArray = args[1]?.isArrayExpression();
  const optionsIndex = args.length >= 3 || argsArray ? 2 : 1;
  const options = args[optionsIndex];
  const shell = propertyValue(options, 'shell')?.node;
  let shellMode = 'unknown';
  if (!args.some((argument) => argument.isSpreadElement())) {
    if (shell?.type === 'BooleanLiteral') {
      shellMode = shell.value ? 'shell' : 'direct';
    } else if (shell?.type === 'StringLiteral' && shell.value) {
      shellMode = 'shell';
    } else if (!options || options.isFunction()) {
      shellMode = 'direct';
    }
  }
  const roles = [role(0, 'executable')];
  if (argsArray || args.length >= 3) {
    roles.push(role(1, 'executable-arguments', shellMode === 'shell'));
  }
  if (options && !options.isFunction()) {
    roles.push(role(optionsIndex, 'shell-option', false, ['shell']));
  }
  return signature('COMMAND_EXECUTION', 'COMMAND_INJECTION', api, method, roles, { shellMode });
}

function httpSignature(api, method, args) {
  const nodeHttp = ['http', 'https'].includes(api.module);
  const axios = api.module === 'axios';
  const keys = axios ? ['url', 'baseURL', 'socketPath'] :
    ['href', 'hostname', 'host', 'port', 'path', 'protocol', 'socketPath'];
  const configAt = (index) => keys.map((key) => role(index, 'destination-option', true, [key]));
  const objectOnly = axios && method === 'request';
  const configRoles = (nodeHttp || (axios && ['axios', 'request'].includes(method))) ? configAt(0) : [];
  const roles = args[0]?.isObjectExpression() || objectOnly ? [] : [role(0, 'destination')];
  const configIndex = nodeHttp || (axios && ['axios', 'get'].includes(method)) ? 1 :
    axios && method === 'post' ? 2 : null;
  if (configIndex !== null && args[configIndex]) {
    configRoles.push(...configAt(configIndex));
  }
  roles.push(...configRoles.filter(({ index }) => args[index]?.isObjectExpression()));
  return signature('HTTP_REQUEST', 'SSRF', api, method, roles, { configRoles });
}

function responseSignature(callee, method, args, requests, getOrigin) {
  const receiver = callee.get('object');
  const api = { kind: 'framework', module: 'express', memberPath: ['response', method] };
  if (isExpressResponse(receiver, requests, getOrigin)) {
    if (method === 'sendFile' || method === 'download') {
      if (args.length === 0 || args.length > (method === 'sendFile' ? 3 : 4) ||
          args.some((arg) => arg.isSpreadElement())) {
        return null;
      }
      const roles = [role(0, 'filesystem-path')];
      const optionsIndex = method === 'download' && !args[1]?.isObjectExpression() ? 2 : 1;
      if (propertyValue(args[optionsIndex], 'root')) {
        roles.push(role(optionsIndex, 'filesystem-root', true, ['root']));
      }
      return signature('FILESYSTEM', 'PATH_TRAVERSAL', api, method, roles);
    }
    if (method === 'redirect') {
      return signature('HTTP_REDIRECT', 'OPEN_REDIRECT', api, method,
        args.length === 1 ? [role(0, 'redirect-destination')] :
          args.length === 2 && args[0].isNumericLiteral()
            ? [role(0, 'status', false), role(1, 'redirect-destination')] : []);
    }
    if (method === 'render') {
      return signature('HTML_RESPONSE', 'XSS', api, method, [role(0, 'template-name', false), role(1, 'template-locals')],
        { htmlContext: 'template-dependent' });
    }
  }
  if (method === 'send' && receiver.isCallExpression()) {
    const type = receiver.get('callee');
    const [media] = receiver.node.arguments;
    if (type.isMemberExpression() && staticMember(type.node) === 'type' &&
        media?.type === 'StringLiteral' && ['html', 'text/html'].includes(media.value.split(';', 1)[0].trim().toLowerCase()) &&
        isExpressResponse(type.get('object'), requests, getOrigin)) {
      return signature('HTML_RESPONSE', 'XSS', api, method, [role(0, 'html-body')], { htmlContext: 'explicit-html' });
    }
  }
  return null;
}

function identifySink(call, getOrigin, requests) {
  if (!CALLS.has(call.node.type)) {
    return null;
  }
  const callee = call.get('callee');
  const args = call.get('arguments');
  if (args.some((argument) => argument.isSpreadElement())) {
    return null;
  }
  if (callee.isIdentifier() && !callee.scope.getBinding(callee.node.name)) {
    const method = callee.node.name;
    if (method === 'require') {
      return null;
    }
    const api = { kind: 'global', module: null, memberPath: [method] };
    if ((method === 'eval' && !call.isNewExpression()) || method === 'Function') {
      const index = method === 'eval' ? 0 : args.length - 1;
      return signature('DANGEROUS_CODE_EXECUTION', 'CODE_EXECUTION', api, method,
        index >= 0 ? [role(index, 'executable-code')] : []);
    }
    if (method === 'fetch' && !call.isNewExpression()) {
      return httpSignature(api, method, args);
    }
  }
  const api = getOrigin(call.node);
  const members = api?.memberPath?.filter((part, index) => index !== 0 || part !== 'default') ?? [];
  const method = members.at(-1);
  if (call.isCallExpression() && api?.kind === 'package' && api.module === 'js-yaml' &&
      members.length === 1 && method === 'load' && args.length === 2 &&
      usesFunctionReconstructionSchema(args[1], getOrigin)) {
    return signature('DESERIALIZATION', 'UNSAFE_DESERIALIZATION', api, method, [role(0, 'serialized-input')]);
  }
  if (api?.kind === 'builtin') {
    if (!call.isNewExpression() && api.module === 'child_process' && members.length === 1 && PROCESS_METHODS.has(method)) {
      return processSignature(api, method, args);
    }
    if (!call.isNewExpression() && ['fs', 'fs/promises'].includes(api.module) && FILE_METHODS.has(method) &&
        (members.length === 1 || (members.length === 2 && members[0] === 'promises'))) {
      if ((api.module === 'fs/promises' || members.length === 2) && !PROMISE_FILE_METHODS.has(method)) {
        return null;
      }
      const roles = [role(0, 'filesystem-path')];
      if (method === 'rename') {
        roles.push(role(1, 'destination-path'));
      } else if (method.startsWith('writeFile')) {
        roles.push(role(1, 'file-content', false));
      }
      return signature('FILESYSTEM', 'PATH_TRAVERSAL', api, method, roles);
    }
    if (!call.isNewExpression() && ['http', 'https'].includes(api.module) && members.length === 1 &&
        ['get', 'request'].includes(method)) {
      return httpSignature(api, method, args);
    }
    if (api.module === 'vm' && members.length === 1 &&
        (call.isNewExpression() ? method === 'Script' : ['runInContext', 'runInNewContext', 'runInThisContext'].includes(method))) {
      return signature('DANGEROUS_CODE_EXECUTION', 'CODE_EXECUTION', api, method, [role(0, 'executable-code')]);
    }
  }
  if (!call.isNewExpression() && api?.kind === 'package' &&
      ((api.module === 'undici' && members.length === 1 && ['fetch', 'request'].includes(method)) ||
       (api.module === 'axios' && ((members.length === 0 && api.importForm !== 'namespace') ||
        (members.length === 1 && ['get', 'post', 'request'].includes(method)))))) {
    return httpSignature(api, method ?? 'axios', args);
  }
  if (call.isNewExpression() || !(callee.isMemberExpression() || callee.isOptionalMemberExpression())) {
    return null;
  }
  const name = staticMember(callee.node);
  if (['redirect', 'render', 'send', 'sendFile', 'download'].includes(name)) {
    return responseSignature(callee, name, args, requests, getOrigin);
  }
  if (!['query', 'execute', 'create'].includes(name) && !DOCUMENT_METHODS.has(name)) {
    return null;
  }
  const instance = resolveInstance(callee.get('object'), getOrigin);
  if (instance?.instance === 'sql-client' && (name === 'query' || (name === 'execute' && instance.module !== 'pg'))) {
    return sqlSignature(instance, name, args);
  }
  const mongoose = instance?.instance === 'mongoose-model';
  if (mongoose && name === 'create' && args.length === 1 && !args[0].isArrayExpression() && !args[0].isSpreadElement()) {
    return signature('DOCUMENT_DATABASE', 'MASS_ASSIGNMENT', instance, name, [role(0, 'record-fields')]);
  }
  if ((mongoose || instance?.instance === 'mongo-collection') && DOCUMENT_METHODS.has(name)) {
    const roles = [role(0, 'query-filter')];
    const modelUpdate = mongoose && MODEL_UPDATE_METHODS.has(name) && args[1]?.node &&
      !args[1].isArrayExpression();
    if (modelUpdate) {
      roles.push(role(1, 'record-fields'));
    }
    const match = signature('DOCUMENT_DATABASE', 'NOSQL_INJECTION', instance, name, roles);
    if (modelUpdate) match.categories.push('MASS_ASSIGNMENT');
    return match;
  }
  return null;
}

module.exports = { getRoleExpression, hasSqlParameterBinding, identifySink };
