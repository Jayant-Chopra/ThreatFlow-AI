const traverse = require('@babel/traverse').default;
const { identifySink } = require('./sinkSignatures');
const { buildModuleProvenance } = require('../model/moduleProvenance');
const { identifyPrototypeWrite } = require('../model/prototypeWrites');
const { identifyRegexEvaluation } = require('../model/regexEvaluation');

const DATABASE_RECEIVERS = new Set(['db', 'connection', 'pool', 'client']);
const DATABASE_METHODS = new Set(['query', 'execute']);
const sinkContexts = new WeakMap();

function formatSinkId(index) {
  return `sink_${String(index).padStart(3, '0')}`;
}

function getStaticMemberName(expression) {
  if (expression?.type === 'Identifier') {
    return expression.name;
  }

  if (
    expression?.type === 'MemberExpression' &&
    !expression.computed &&
    expression.property.type === 'Identifier'
  ) {
    const objectName = getStaticMemberName(expression.object);
    return objectName ? `${objectName}.${expression.property.name}` : null;
  }

  return null;
}

function getMemberSinkMetadata(callee) {
  if (
    callee.type !== 'MemberExpression' ||
    callee.computed ||
    callee.object.type !== 'Identifier' ||
    callee.property.type !== 'Identifier'
  ) {
    return null;
  }

  const receiver = callee.object.name;
  const method = callee.property.name;
  const name = getStaticMemberName(callee);

  if (DATABASE_RECEIVERS.has(receiver) && DATABASE_METHODS.has(method)) {
    return { type: 'DATABASE', name };
  }

  return null;
}

function getSinkMetadata(node) {
  if (node.type === 'NewExpression' && node.callee.type === 'Identifier' && node.callee.name === 'Function') {
    return { type: 'DANGEROUS_CODE_EXECUTION', name: 'Function' };
  }

  if (node.type !== 'CallExpression') {
    return null;
  }

  if (node.callee.type === 'Identifier') {
    if (node.callee.name === 'eval' || node.callee.name === 'Function') {
      return { type: 'DANGEROUS_CODE_EXECUTION', name: node.callee.name };
    }
  }

  return getMemberSinkMetadata(node.callee);
}

function getContainingFunctionNode(nodePath) {
  return nodePath.findParent((parentPath) => parentPath.isFunction())?.node ?? null;
}

function getSinkContext(sink) {
  return sinkContexts.get(sink) ?? null;
}

function extractSinks(parsedFile, startIndex = 1, { getOrigin, requests = new Map(), onRegexIssue = () => {} } = {}) {
  if (!parsedFile?.ast) {
    return [];
  }

  const sinks = [];
  if (!getOrigin) {
    const resolve = buildModuleProvenance([parsedFile], new Map(), new Map());
    getOrigin = (node) => resolve(parsedFile.file, node);
  }

  traverse(parsedFile.ast, {
    'AssignmentExpression|CallExpression|OptionalCallExpression|NewExpression'(nodePath) {
      const write = identifyPrototypeWrite(nodePath);
      if (write) {
        const signature = {
          type: 'PROTOTYPE_WRITE', method: write.method,
          categories: ['PROTOTYPE_POLLUTION'],
          roles: write.inputs.map((_, index) => ({ index, role: 'property-key', relevant: true, propertyPath: [] }))
        };
        const sink = {
          id: formatSinkId(startIndex + sinks.length), type: signature.type, name: write.method,
          file: parsedFile.file, line: nodePath.node.loc?.start.line ?? null
        };
        sinkContexts.set(sink, { node: nodePath.node, functionNode: getContainingFunctionNode(nodePath), signature });
        sinks.push(sink);
        return;
      }
      if (nodePath.isAssignmentExpression()) return;
      const regex = identifyRegexEvaluation(nodePath);
      if (regex?.issue) onRegexIssue(regex.issue);
      const match = regex && !regex.issue ? regex : identifySink(nodePath, getOrigin, requests);
      const { callee } = nodePath.node;
      const signature = match ? {
        ...match,
        invocation: nodePath.node.type,
        calleeForm: callee.type === 'Identifier'
          ? (match.api.kind === 'global' ? 'global' : callee.name === match.method ? 'imported-binding' : 'imported-alias')
          : (match.api.instance ? 'instance-member' : match.api.kind === 'framework' ? 'response-member' : 'member')
      } : null;
      const origin = getOrigin(nodePath.node);
      const shadowedCodeGlobal = callee.type === 'Identifier' && ['eval', 'Function'].includes(callee.name) &&
        nodePath.scope.getBinding(callee.name);
      // Compatibility records remain separate from provenance-backed signatures.
      const legacy = !signature && !shadowedCodeGlobal && (!origin || origin.kind === 'local-binding' ||
        (origin.kind === 'unresolved' && origin.reason === 'unbound-identifier'))
        ? getSinkMetadata(nodePath.node) : null;
      const metadata = signature ?? legacy;
      if (!metadata) {
        return;
      }

      const sink = {
        id: formatSinkId(startIndex + sinks.length),
        type: metadata.type,
        name: metadata.name ?? getStaticMemberName(callee) ?? metadata.method,
        file: parsedFile.file,
        line: nodePath.node.loc?.start.line ?? null
      };
      sinkContexts.set(sink, {
        arguments: nodePath.node.arguments,
        callee: nodePath.node.callee,
        functionNode: getContainingFunctionNode(nodePath),
        node: nodePath.node,
        signature
      });
      sinks.push(sink);
    }
  });

  return sinks;
}

function extractSinksFromParsedFiles(parsedFiles) {
  const sinks = [];

  for (const parsedFile of parsedFiles) {
    sinks.push(...extractSinks(parsedFile, sinks.length + 1));
  }

  return sinks;
}

module.exports = {
  extractSinks,
  extractSinksFromParsedFiles,
  getSinkContext
};
