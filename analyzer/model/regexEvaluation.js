const { literalValue, resolveConstant } = require('./staticOptions');

const MAX_PATTERN_LENGTH = 512;
const MAX_DEPTH = 16;
const MAX_GUARDED_LENGTH = 16;

function assessPattern(pattern, flags) {
  if (pattern.length > MAX_PATTERN_LENGTH || flags.length > MAX_PATTERN_LENGTH) return 'limit';
  if (flags !== '' && flags !== 'u') return 'unsupported';
  let index = pattern.startsWith('^') ? 1 : 0;
  const end = pattern.endsWith('$') ? pattern.length - 1 : pattern.length;
  let failure;

  function group(depth) {
    if (depth > MAX_DEPTH) {
      failure = 'limit';
      return [];
    }
    const alternatives = [[]];
    while (!failure && index < end && pattern[index] !== ')') {
      const char = pattern[index++];
      if (char === '|') {
        alternatives.push([]);
        continue;
      }
      let token;
      if (char === '(') {
        const nested = group(depth + 1);
        if (failure) break;
        if (index >= end || pattern[index++] !== ')') {
          failure = 'invalid';
          break;
        }
        token = { nested };
      } else if ('[]{}\\.^$'.includes(char)) {
        failure = 'unsupported';
        break;
      } else if ('*+?'.includes(char)) {
        failure = char === '?' ? 'unsupported' : 'invalid';
        break;
      } else {
        token = { char };
      }
      if (index < end && '*+?'.includes(pattern[index])) token.repeat = pattern[index++];
      alternatives.at(-1).push(token);
    }
    return alternatives;
  }

  const alternatives = group(0);
  if (failure) return failure;
  if (index !== end) return 'invalid';
  if (!pattern.startsWith('^') || !pattern.endsWith('$') || alternatives.length !== 1) return 'no-match';
  const [only] = alternatives;
  if (only.length !== 1 || !['+', '*'].includes(only[0].repeat) || !only[0].nested) return 'no-match';
  const arms = only[0].nested;
  if (arms.length === 1 && arms[0].length === 1) {
    const [inner] = arms[0];
    if (inner.char && inner.repeat === '+') return 'nested';
  }
  if (arms.length === 2 && arms.every((arm) => arm.length && arm.every(({ char, repeat }) => char && !repeat))) {
    const [short, long] = arms.map((arm) => arm.map(({ char }) => char).join('')).sort((a, b) => a.length - b.length);
    if (short + short === long) return 'alternation';
  }
  return 'no-match';
}

function resolvePattern(receiver) {
  const regex = resolveConstant(receiver, true);
  if (regex?.isRegExpLiteral()) return { pattern: regex.node.pattern, flags: regex.node.flags, line: regex.node.loc.start.line };
  if (!regex?.isNewExpression() && !regex?.isCallExpression()) return null;
  const callee = regex.get('callee');
  if (!callee.isIdentifier({ name: 'RegExp' }) || callee.scope.getBinding('RegExp')) return null;
  const args = regex.get('arguments');
  if (args.length < 1 || args.length > 2 || args.some((arg) => arg.isSpreadElement())) return null;
  const pattern = literalValue(args[0]);
  const flags = args[1] ? literalValue(args[1]) : '';
  return typeof pattern === 'string' && typeof flags === 'string'
    ? { pattern, flags, line: regex.node.loc.start.line } : null;
}

function isBounded(input) {
  if (typeof literalValue(input) === 'string') return true;
  if (!input.isIdentifier()) return false;
  const binding = input.scope.getBinding(input.node.name);
  if (!binding?.constant) return false;
  const same = (path) => path.isIdentifier({ name: input.node.name }) && path.scope.getBinding(path.node.name) === binding;
  for (let path = input; path.parentPath && !path.isFunction(); path = path.parentPath) {
    if (path.key !== 'consequent' || !path.parentPath.isIfStatement()) continue;
    const test = path.parentPath.get('test');
    if (!test.isLogicalExpression({ operator: '&&' })) continue;
    const type = test.get('left');
    const length = test.get('right');
    if (!type.isBinaryExpression({ operator: '===' }) || !length.isBinaryExpression({ operator: '<=' })) continue;
    const typeofInput = type.get('left');
    const property = length.get('left');
    const bound = length.get('right');
    if (typeofInput.isUnaryExpression({ operator: 'typeof' }) && same(typeofInput.get('argument')) &&
        type.get('right').isStringLiteral({ value: 'string' }) && property.isMemberExpression() &&
        !property.node.computed && property.get('property').isIdentifier({ name: 'length' }) &&
        same(property.get('object')) && bound.isNumericLiteral() && Number.isInteger(bound.node.value) &&
        bound.node.value >= 0 && bound.node.value <= MAX_GUARDED_LENGTH) return true;
  }
  return false;
}

function identifyRegexEvaluation(path) {
  if (!path.isCallExpression()) return null;
  const callee = path.get('callee');
  const [input] = path.get('arguments');
  if (!callee.isMemberExpression() || callee.node.computed || !input || input.isSpreadElement() || path.node.arguments.length !== 1) return null;
  const method = callee.node.property.name;
  if (method !== 'test' && method !== 'exec') return null;
  const regex = resolvePattern(callee.get('object'));
  if (!regex) return null;
  const shape = assessPattern(regex.pattern, regex.flags);
  if (shape === 'limit' || shape === 'invalid') return { issue: shape };
  if (!['nested', 'alternation'].includes(shape) || isBounded(input)) return null;
  return {
    type: 'REGEX_EVALUATION', name: `RegExp.${method}`, method, api: { kind: 'global' },
    categories: ['REDOS'], regexLine: regex.line, shape,
    roles: [{ index: 0, role: 'regex-input', propertyPath: [], relevant: true }]
  };
}

module.exports = { assessPattern, identifyRegexEvaluation };
