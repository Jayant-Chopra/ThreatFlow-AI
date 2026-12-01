const traverse = require('@babel/traverse').default;
const { isExpressResponse } = require('./expressRequests');

const SENSITIVE_COOKIE = /^(?:sid|connect\.sid|session(?:[_.-]?(?:id|token))?|auth(?:[_.-]?token)?|access[_.-]?token|refresh[_.-]?token)$/i;

function isSensitiveCookieName(name) {
  return typeof name === 'string' && SENSITIVE_COOKIE.test(name.replace(/^__(?:Host|Secure)-/, ''));
}

const { literalValue, resolveConstant, staticObject } = require('./staticOptions');

function addSensitiveValue(values, input, allowArray) {
  const value = literalValue(input);
  if (typeof value === 'string' && value) {
    values.add(value);
  }
  if (allowArray) {
    const array = resolveConstant(input, true);
    if (array?.isArrayExpression()) {
      for (const element of array.get('elements')) {
        addSensitiveValue(values, element, false);
      }
    }
  }
}

function describeIssues(options, session) {
  const issues = [];
  const option = (key, defaultValue) => options.has(key) ? literalValue(options.get(key)) : defaultValue;
  const secure = option('secure', false);
  const httpOnly = option('httpOnly', session);
  const sameSite = option('sameSite', undefined);
  if (secure === false) {
    const reason = options.has('secure') ? 'Secure is explicitly disabled' : 'Secure is omitted and defaults to off';
    issues.push(typeof sameSite === 'string' && sameSite.toLowerCase() === 'none'
      ? `${reason} while SameSite=None is configured` : reason);
  }
  if (httpOnly === false) {
    issues.push(options.has('httpOnly') ? 'HttpOnly is explicitly disabled' : 'HttpOnly is omitted and defaults to off');
  }
  return issues;
}

function collectCookieConfiguration(parsedFiles, requests, getOrigin, getFunctionId) {
  const sites = [];
  const sensitiveValues = new Set();
  for (const { ast, file } of parsedFiles) {
    if (!ast || (!requests.size && !getOrigin.hasModuleCall('package', 'express-session', file))) {
      continue;
    }
    traverse(ast, {
      CallExpression(call) {
        const callee = call.get('callee');
        const args = call.get('arguments');
        if (args.some((argument) => argument.isSpreadElement())) {
          return;
        }
        const origin = getOrigin(file, call.node);
        const session = origin?.kind === 'package' && origin.module === 'express-session' &&
          (origin.memberPath.length === 0 && origin.importForm === 'require' ||
           origin.memberPath.length === 1 && origin.memberPath[0] === 'default');
        let options;
        let api;
        if (session && args.length === 1) {
          const config = staticObject(args[0]);
          addSensitiveValue(sensitiveValues, config?.get('secret'), true);
          options = config && staticObject(config.get('cookie'));
          api = 'express-session';
        } else if (callee.isMemberExpression() && args.length >= 2 && args.length <= 3 &&
            (callee.node.computed ? callee.get('property').isStringLiteral({ value: 'cookie' }) :
              callee.get('property').isIdentifier({ name: 'cookie' })) &&
            origin?.reason !== 'cyclic-or-mutated-binding' &&
            isExpressResponse(callee.get('object'), requests, (node) => getOrigin(file, node))) {
          const name = literalValue(args[0]);
          if (!isSensitiveCookieName(name)) {
            return;
          }
          addSensitiveValue(sensitiveValues, args[1], false);
          options = staticObject(args[2]);
          api = 'Express response.cookie';
        }
        if (!options) {
          return;
        }
        const issues = describeIssues(options, session);
        if (issues.length) {
          sites.push({
            file, line: call.node.loc.start.line, column: call.node.loc.start.column + 1,
            functionId: getFunctionId(call.getFunctionParent()?.node),
            evidence: `${api} configures a security-sensitive cookie: ${issues.join('; ')}.`
          });
        }
      }
    });
  }
  return { sites, sensitiveValues };
}

module.exports = { collectCookieConfiguration, isSensitiveCookieName };
