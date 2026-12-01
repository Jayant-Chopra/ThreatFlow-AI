const traverse = require('@babel/traverse').default;
const { developmentOnly } = require('./executionGuards');
const { literalValue, resolveConstant, staticObject } = require('./staticOptions');

const MATERIAL = ['key', 'cert', 'pfx', 'passphrase', 'ca'];
const ENV_SETTING = 'NODE_TLS_REJECT_UNAUTHORIZED';

function memberName(path) {
  if (!path?.isMemberExpression()) return null;
  const property = path.get('property');
  return path.node.computed ? (property.isStringLiteral() ? property.node.value : null)
    : (property.isIdentifier() ? property.node.name : null);
}

function apiMember(origin, kind, module) {
  if (origin?.kind !== kind || origin.module !== module) return null;
  const path = origin.memberPath.filter((member, index) => index !== 0 || member !== 'default');
  return path.length === 1 ? path[0] : null;
}

function optionObject(path) {
  return path ? staticObject(path) : null;
}

function httpsOptions(args) {
  const first = optionObject(args[0]);
  if (first) return first;
  const url = literalValue(args[0]);
  return typeof url === 'string' && /^https:\/\//i.test(url) ? optionObject(args[1]) : null;
}

function tlsOptions(args) {
  const first = optionObject(args[0]);
  if (first) return first;
  if (!resolveConstant(args[0])?.isNumericLiteral()) return null;
  const index = typeof literalValue(args[1]) === 'string' ? 2 : 1;
  return optionObject(args[index]);
}

function axiosOptions(origin, args) {
  const method = apiMember(origin, 'package', 'axios');
  if (method === 'get' || method === 'post') return optionObject(args[method === 'get' ? 1 : 2]);
  if (method === 'request' || method === 'create') return optionObject(args[0]);
  if (origin?.kind === 'package' && origin.module === 'axios' && origin.importForm !== 'namespace' &&
      (origin.memberPath.length === 0 || origin.memberPath.length === 1 && origin.memberPath[0] === 'default')) {
    return optionObject(args[0]) ?? (typeof literalValue(args[0]) === 'string' ? optionObject(args[1]) : null);
  }
  return null;
}

function disablesProcessVerification(path, getOrigin) {
  if (!path.isAssignmentExpression({ operator: '=' }) || literalValue(path.get('right')) !== '0') return false;
  const target = path.get('left');
  if (memberName(target) !== ENV_SETTING) return false;
  const environment = target.get('object');
  if (memberName(environment) !== 'env') return false;
  const process = environment.get('object');
  return (process.isIdentifier({ name: 'process' }) && !process.scope.getBinding('process')) ||
    (getOrigin(process.node)?.kind === 'builtin' && getOrigin(process.node)?.module === 'process' &&
      getOrigin(process.node).memberPath.every((member) => member === 'default'));
}

function collectTlsConfiguration(parsedFiles, getApiProvenance, getFunctionId) {
  const sites = [];
  const sensitiveValues = new Set();
  for (const { ast, file } of parsedFiles) {
    if (!ast) continue;
    const getOrigin = (node) => getApiProvenance(file, node);
    const usage = new Map();
    const agents = new Map();
    function record(path, evidence) {
      const site = {
        file, line: path.node.loc.start.line, column: path.node.loc.start.column + 1,
        functionId: getFunctionId(path.getFunctionParent()?.node),
        evidence: developmentOnly(path) ? `${evidence} A development guard is visible; deployment is unverified.` : evidence
      };
      sites.push(site);
      return site;
    }
    function redactMaterial(options) {
      for (const field of MATERIAL) {
        const value = resolveConstant(options?.get(field));
        const entries = value?.isArrayExpression() ? value.get('elements') : [value];
        for (const entry of entries) {
          const text = literalValue(entry);
          if (typeof text === 'string' && text) sensitiveValues.add(text);
        }
      }
    }
    function trackAgent(options, property, client) {
      const instance = resolveConstant(options?.get(property), true);
      if (!instance?.isNewExpression() || apiMember(getOrigin(instance.node), 'builtin', 'https') !== 'Agent') return;
      const clients = usage.get(instance.node) ?? new Set();
      clients.add(client);
      usage.set(instance.node, clients);
    }
    traverse(ast, {
      AssignmentExpression(path) {
        if (disablesProcessVerification(path, getOrigin)) {
          record(path, 'A Node process environment assignment disables TLS certificate verification.');
        }
      },
      NewExpression(call) {
        if (apiMember(getOrigin(call.node), 'builtin', 'https') !== 'Agent') return;
        const options = optionObject(call.get('arguments')[0]);
        redactMaterial(options);
        if (literalValue(options?.get('rejectUnauthorized')) === false) {
          agents.set(call.node, record(call, 'A verified Node HTTPS agent disables certificate verification.'));
        }
      },
      CallExpression(call) {
        const origin = getOrigin(call.node);
        const args = call.get('arguments');
        if (args.some((argument) => argument.isSpreadElement())) return;
        const https = apiMember(origin, 'builtin', 'https');
        const tls = apiMember(origin, 'builtin', 'tls');
        if (['request', 'get'].includes(https) || tls === 'connect') {
          const options = https ? httpsOptions(args) : tlsOptions(args);
          redactMaterial(options);
          const protocol = literalValue(options?.get('protocol'));
          if (literalValue(options?.get('rejectUnauthorized')) === false &&
              (!https || protocol === undefined || protocol === 'https:')) {
            record(call, `Verified Node ${https ? 'HTTPS' : 'TLS'} client options disable certificate verification.`);
          }
          if (https) trackAgent(options, 'agent', 'Node HTTPS');
        } else {
          trackAgent(axiosOptions(origin, args), 'httpsAgent', 'Axios');
        }
      }
    });
    for (const [node, site] of agents) {
      const clients = usage.get(node);
      if (clients?.size) {
        site.evidence += ` This agent is supplied to a verified ${[...clients].sort().join(' and ')} configuration.`;
      }
    }
  }
  return { sites, sensitiveValues };
}

module.exports = { collectTlsConfiguration };
