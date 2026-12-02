const traverse = require('@babel/traverse').default;
const { getNodeCryptoMethod } = require('../model/cryptoProvenance');

const REDACTED = '[REDACTED]';
const CREDENTIAL_NAME = /^(?:password|passwd|passphrase|passcode|secret|token|apikey|accesstoken|authtoken|refreshtoken|clientsecret|accesskey|secretaccesskey|privatekey|authorization)$/i;
const AMBIGUOUS_NAME = /^(?:secret|token|accesskey)$/i;
const PLACEHOLDER = /^(?:example|sample|fixture|dummy|placeholder|changeme|change[-_ ]?me|redacted|<[^<>]+>|\$\{[^}]+\}|your[-_ ].+|x+|\*+)$/i;
const CONNECTION_URI = /^(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|rediss?|amqps?):\/\//i;
const URL_USERINFO = /([a-z][a-z\d+.-]*:\/\/)([^\s/?#"'<>]+)@/gi;
const PRIVATE_KEY = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const JWT_LIKE = /\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?![A-Za-z0-9_-])/g;
const LOCAL_PATH = /(?<![\w/])(?:[a-z]:[\\/]|\/(?:Users|home|private\/var|tmp)\/)[^\s"'<>()[\]{};,]*/gi;
const DISPLAY_CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/gu;
const DISPLAY_FIELDS = new Set(['name', 'path', 'handler', 'expression', 'source', 'sink', 'evidence', 'title', 'message']);

function addUriValue(values, value) {
  values.add(value);
  if (value.includes('%')) {
    try {
      values.add(decodeURIComponent(value));
    } catch {
      // A malformed escape still retains its original spelling for redaction.
    }
  }
}

function staticName(node) {
  return node?.type === 'Identifier' ? node.name : node?.type === 'StringLiteral' ? node.value : '';
}

function credentialSlot(literal) {
  const fallback = literal.parentPath.isLogicalExpression() && literal.key === 'right' &&
    ['||', '??'].includes(literal.parentPath.node.operator);
  const slot = fallback ? literal.parentPath : literal;
  const parent = slot.parentPath;
  let name = '';
  if (parent.isVariableDeclarator() && slot.key === 'init') {
    name = staticName(parent.node.id);
  } else if (parent.isObjectProperty() && slot.key === 'value' &&
    (!parent.node.computed || parent.node.key.type === 'StringLiteral')) {
    name = staticName(parent.node.key);
  } else if (parent.isAssignmentExpression({ operator: '=' }) && slot.key === 'right') {
    const left = parent.node.left;
    name = left.type === 'MemberExpression' && (!left.computed || left.property.type === 'StringLiteral')
      ? staticName(left.property) : staticName(left);
  }
  return { name, normalized: name.replace(/[_-]/g, ''), fallback };
}

function credentialArgument(argument, file, getOrigin) {
  const call = argument.parentPath;
  if (!call?.isCallExpression() || argument.listKey !== 'arguments' || argument.key !== 1 ||
      call.node.arguments.some(({ type }) => type === 'SpreadElement')) {
    return null;
  }
  const origin = getOrigin(file, call.node);
  const members = origin?.memberPath?.filter((name, index) => index !== 0 || name !== 'default') ?? [];
  if (origin?.kind === 'package' && origin.module === 'jsonwebtoken' && members.length === 1 &&
      ['sign', 'verify'].includes(members[0])) {
    return `jsonwebtoken.${members[0]} key argument`;
  }
  const cryptoMethod = getNodeCryptoMethod(origin);
  return ['createCipheriv', 'createDecipheriv', 'createHmac'].includes(cryptoMethod)
    ? 'crypto-key-redaction' : null;
}

function collectCredentialEvidence(parsedFiles, getOrigin, getFunctionId) {
  const values = new Set();
  const sites = [];
  function inspect(file, literal, value) {
    if (!value) {
      return;
    }
    const { name, normalized, fallback } = credentialSlot(literal);
    const namedSlot = CREDENTIAL_NAME.test(normalized);
    const argument = fallback ? literal.parentPath : literal;
    let api = credentialArgument(argument, file, getOrigin);
    const declaration = argument.parentPath;
    if (!api && declaration.isVariableDeclarator() && declaration.node.id.type === 'Identifier') {
      const binding = declaration.scope.getBinding(declaration.node.id.name);
      if (binding?.constant) {
        const roles = binding.referencePaths.map((ref) => credentialArgument(ref, file, getOrigin));
        api = roles.find((role) => role && role !== 'crypto-key-redaction') ??
          roles.find((role) => role === 'crypto-key-redaction');
      }
    }
    const publicKey = /-----BEGIN (?:(?:RSA |EC )?PUBLIC KEY|CERTIFICATE)-----/.test(value);
    if (namedSlot || (api && !publicKey)) {
      values.add(value);
    }
    let hasConnectionPassword = false;
    for (const [, , userinfo] of value.matchAll(URL_USERINFO)) {
      addUriValue(values, userinfo);
      const separator = userinfo.indexOf(':');
      if (separator !== -1 && separator + 1 < userinfo.length) {
        const password = userinfo.slice(separator + 1);
        addUriValue(values, password);
        hasConnectionPassword ||= !PLACEHOLDER.test(password);
      }
    }
    const privateKeys = [...value.matchAll(PRIVATE_KEY)];
    for (const [key] of privateKeys) {
      values.add(key);
    }
    for (const [token] of value.matchAll(JWT_LIKE)) values.add(token);
    const distinctive = value.length >= 12 && /[a-z]/i.test(value) && /\d/.test(value) && !/\s/.test(value);
    const usefulName = namedSlot && (!AMBIGUOUS_NAME.test(normalized) || distinctive);
    const description = hasConnectionPassword && CONNECTION_URI.test(value)
      ? 'a connection URI with an inline password'
      : api && api !== 'crypto-key-redaction' && !publicKey ? `the ${api}`
        : usefulName ? `${fallback ? 'a fallback for' : 'the value assigned to'} ${name}`
          : privateKeys.length ? 'an inline private-key block' : null;
    if (description && value.trim() && !PLACEHOLDER.test(value.trim()) && !publicKey) {
      sites.push({
        file,
        line: literal.node.loc.start.line,
        column: literal.node.loc.start.column + 1,
        functionId: getFunctionId(literal.getFunctionParent()?.node),
        evidence: `A credential literal is present in ${description}. Value: ${REDACTED}.`
      });
    }
  }
  for (const { file, ast } of parsedFiles) {
    if (!ast) {
      continue;
    }
    traverse(ast, {
      StringLiteral(literal) { inspect(file, literal, literal.node.value); },
      TemplateLiteral(literal) {
        if (literal.node.expressions.length === 0) {
          inspect(file, literal, literal.node.quasis[0].value.cooked);
        }
      }
    });
  }
  return { values, sites };
}

const escapePattern = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const normalizeEscapes = (text) => text.replace(/%[0-9a-fA-F]{2}/g, (octet) => octet.toUpperCase());

function splitEncoded(text, encoded) {
  const canonical = normalizeEscapes(text);
  const pieces = [];
  let start = 0;
  for (let index = canonical.indexOf(encoded); index !== -1; index = canonical.indexOf(encoded, start)) {
    pieces.push(text.slice(start, index));
    start = index + encoded.length;
  }
  pieces.push(text.slice(start));
  return pieces;
}

function encodedForm(value) {
  try {
    const encoded = encodeURIComponent(value);
    if (encoded !== value) return encoded;
  } catch {
    // Lone surrogates still retain their literal and JSON-escaped forms.
  }
}

function createEvidenceRedactor(sensitiveValues = []) {
  const values = [...new Set([...sensitiveValues].filter((value) => typeof value === 'string' && value))];
  const encoded = new Set(values.map(encodedForm).filter(Boolean));
  const forms = new Set([...values.flatMap((value) => [value, JSON.stringify(value).slice(1, -1)]), ...encoded]);
  const replacements = [...forms].sort((a, b) => b.length - a.length).map((value) => {
    if (encoded.has(value)) {
      return { [Symbol.split]: (text) => splitEncoded(text, value) };
    }
    return value.length >= 4 ? value : new RegExp(`(?<![\\w$])${escapePattern(value)}(?![\\w$])`, 'g');
  });
  return (text) => {
    if (typeof text !== 'string') {
      return text;
    }
    // Mask complete recognized values before partial URI or path replacement.
    let parts = [text];
    for (const pattern of replacements) {
      parts = parts.flatMap((part) => part === null ? [null]
        : part.split(pattern).flatMap((piece, index) => index ? [null, piece] : [piece]));
    }
    return parts.map((part) => part ?? REDACTED).join('')
      .replace(URL_USERINFO, (_, scheme) => `${scheme}${REDACTED}@`)
      .replace(PRIVATE_KEY, REDACTED).replace(JWT_LIKE, REDACTED)
      .replace(LOCAL_PATH, REDACTED).replace(DISPLAY_CONTROL, REDACTED);
  };
}

function redactAnalyzerOutput(output, redact = createEvidenceRedactor()) {
  const renamed = new Map();
  const paths = new Set(output.files.map(({ path }) => path));
  let next = 1;
  for (const { path } of output.files) {
    if (redact(path) !== path || /[\r\n\t\u2028\u2029]/u.test(path)) {
      let replacement;
      do {
        replacement = `[REDACTED]-file-${next++}.js`;
      } while (paths.has(replacement));
      renamed.set(path, replacement);
    }
  }
  function cleanRecord(record) {
    return Object.fromEntries(Object.entries(record).map(([key, value]) => [
      key, key === 'file' ? (renamed.get(value) ?? value) : DISPLAY_FIELDS.has(key) ? redact(value) : value
    ]));
  }
  const routes = output.routes.map(cleanRecord);
  const originalRouteById = new Map(output.routes.map((route) => [route.id, route]));
  const routeById = new Map(routes.map((route) => [route.id, route]));
  return {
    ...output,
    project: cleanRecord(output.project),
    files: output.files.map((record) => ({ ...record, path: renamed.get(record.path) ?? record.path })),
    routes,
    functions: output.functions.map(cleanRecord),
    sources: output.sources.map(cleanRecord),
    sinks: output.sinks.map(cleanRecord),
    variables: output.variables.map(cleanRecord),
    diagnostics: output.diagnostics.map(cleanRecord),
    findings: output.findings.map((record) => {
      const finding = cleanRecord(record);
      if (record.route !== null && record.routeIds?.length === 1) {
        const route = routeById.get(record.routeIds[0]);
        const original = originalRouteById.get(record.routeIds[0]);
        if (route && record.route === `${original.method} ${original.path}`) {
          finding.route = `${route.method} ${route.path}`;
        }
      }
      return finding;
    })
  };
}

module.exports = { collectCredentialEvidence, createEvidenceRedactor, redactAnalyzerOutput };
