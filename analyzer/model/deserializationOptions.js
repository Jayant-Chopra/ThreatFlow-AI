const { resolveConstant, staticObject } = require('./staticOptions');

function isPackageMember(origin, module, expected) {
  if (origin?.kind !== 'package' || origin.module !== module) return false;
  const parts = origin.memberPath[0] === 'default' ? origin.memberPath.slice(1) : origin.memberPath;
  return parts.length === expected.length && parts.every((part, index) => part === expected[index]);
}

function usesFunctionReconstructionSchema(options, getOrigin) {
  const schema = resolveConstant(staticObject(options)?.get('schema'), true);
  if (!schema?.isCallExpression() || !isPackageMember(getOrigin(schema.node), 'js-yaml', ['DEFAULT_SCHEMA', 'extend'])) {
    return false;
  }
  const [types] = schema.get('arguments');
  return schema.node.arguments.length === 1 && !types.isSpreadElement() &&
    isPackageMember(getOrigin(types.node), 'js-yaml-js-types', ['all']);
}

module.exports = { usesFunctionReconstructionSchema };
