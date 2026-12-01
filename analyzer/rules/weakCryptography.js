const traverse = require('@babel/traverse').default;
const { getNodeCryptoMethod } = require('../model/cryptoProvenance');
const { getImplementedRuleMetadata, RULE_IDS } = require('./ruleMetadata');

const { type: id, detectionMethod } = getImplementedRuleMetadata(RULE_IDS.WEAK_CRYPTOGRAPHY);
const WEAK_HASHES = new Set(['md5', 'sha1', 'sha-1']);
const WEAK_SIGNATURES = new Set([...WEAK_HASHES, 'rsa-md5', 'rsa-sha1']);
const WEAK_CIPHERS = new Set(['des', 'des-cbc', 'des-ecb', 'des-ede', 'des-ede-cbc', 'des-ede3', 'des-ede3-cbc',
  'des-ede3-ecb', 'des3', 'rc4', 'rc4-40']);
const CREDENTIAL_INPUT = /^(?:password|passwd|passphrase|pin|passwordconfirmation)$/i;

function resolveAlgorithm(argument) {
  const seen = new Set();
  let current = argument;
  while (current?.isIdentifier() && seen.size < 16) {
    const binding = current.scope.getBinding(current.node.name);
    if (binding?.kind !== 'const' || !binding.constant || !binding.path.isVariableDeclarator() ||
        binding.path.node.end > current.node.start || seen.has(binding)) {
      return null;
    }
    seen.add(binding);
    current = binding.path.get('init');
  }
  if (current?.isStringLiteral()) {
    return current.node.value.toLowerCase();
  }
  if (current?.isTemplateLiteral() && current.node.expressions.length === 0) {
    return current.node.quasis[0].value.cooked?.toLowerCase() ?? null;
  }
  return null;
}

function memberName(node) {
  return node.computed ? (node.property.type === 'StringLiteral' ? node.property.value : '') : node.property.name;
}

function isCredentialInput(argument) {
  const name = argument?.isIdentifier() ? argument.node.name :
    argument?.isMemberExpression() ? memberName(argument.node) : '';
  return CREDENTIAL_INPUT.test(name);
}

function feedsCredentialHash(call) {
  function hasCredentialUpdate(receiver) {
    const member = receiver?.parentPath;
    const update = member?.parentPath;
    return member?.isMemberExpression() && receiver.key === 'object' &&
      memberName(member.node) === 'update' && update?.isCallExpression() &&
      member.key === 'callee' && isCredentialInput(update.get('arguments')[0]);
  }
  if (hasCredentialUpdate(call)) {
    return true;
  }
  const declaration = call.parentPath;
  if (!declaration.isVariableDeclarator() || declaration.node.id.type !== 'Identifier') {
    return false;
  }
  const binding = declaration.scope.getBinding(declaration.node.id.name);
  return binding?.constant && binding.referencePaths.some(hasCredentialUpdate);
}

function isWeakSelection(method, algorithm, call) {
  switch (method) {
    case 'createHash':
      return WEAK_HASHES.has(algorithm) && feedsCredentialHash(call);
    case 'hash':
      return WEAK_HASHES.has(algorithm) && isCredentialInput(call.get('arguments')[1]);
    case 'createHmac':
      return algorithm === 'md5';
    case 'createSign':
      return WEAK_SIGNATURES.has(algorithm);
    case 'createCipheriv':
      return WEAK_CIPHERS.has(algorithm);
    default:
      return false;
  }
}

function run({ parsedFiles, getApiProvenance, hasApiModuleCall }) {
  const candidates = [];
  for (const { file, ast } of parsedFiles) {
    if (!hasApiModuleCall('builtin', 'crypto', file)) {
      continue;
    }
    // The context freezes its AST snapshot. Babel builds its own scopes on the copy.
    traverse(structuredClone(ast), {
      CallExpression(call) {
        const method = getNodeCryptoMethod(getApiProvenance(file, call.node));
        const args = call.get('arguments');
        if (!method || args.some((arg) => arg.isSpreadElement())) {
          return;
        }
        const algorithm = resolveAlgorithm(args[0]);
        if (!isWeakSelection(method, algorithm, call)) {
          return;
        }
        candidates.push({
          file, line: call.node.loc.start.line, column: call.node.loc.start.column + 1,
          title: 'Potential Weak Cryptographic Algorithm',
          confidence: ['hash', 'createHash'].includes(method) ? 'MEDIUM' : 'HIGH',
          evidence: `Verified Node crypto.${method} selects ${algorithm} in a supported security context.`
        });
      }
    });
  }
  return candidates;
}

const weakCryptographyRule = { id, detectionMethod, requires: ['parsedFiles'], run };

module.exports = { weakCryptographyRule };
