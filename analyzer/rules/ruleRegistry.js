const { defineRules } = require('./ruleDefinition');
const { createAnalysisContext } = require('../model/analysisContext');
const { RuleIncompleteError, InvalidFindingCandidateError } = require('./ruleErrors');

function reportRuleFailure(rule, error, context, diagnostics) {
  const invalid = error instanceof InvalidFindingCandidateError;
  const code = invalid ? 'INVALID_RULE_CANDIDATE' : 'RULE_INCOMPLETE';
  const message = invalid
    ? `Rule ${rule.id} produced an invalid finding candidate.`
    : `Rule ${rule.id} could not complete analysis.`;
  const file = invalid || error instanceof RuleIncompleteError ? context.getFile(error.file) : null;
  if (file?.status !== 'PARSED') {
    throw new Error(message);
  }
  diagnostics.push({ file: file.path, code, message });
}

function createRuleRegistry(definitions) {
  const rules = defineRules(definitions);
  const rulesById = new Map(rules.map((rule) => [rule.id, rule]));

  function getRule(id) {
    return rulesById.get(id) ?? null;
  }

  function selectRules(enabledIds) {
    if (enabledIds === undefined) {
      return rules;
    }
    if (!Array.isArray(enabledIds)) {
      throw new TypeError('Enabled rule IDs must be an array.');
    }

    const selectedIds = new Set();
    for (const id of enabledIds) {
      if (typeof id !== 'string' || !id.trim()) {
        throw new TypeError('Enabled rule IDs must be nonempty strings.');
      }
      if (!rulesById.has(id)) {
        throw new Error(`Cannot enable unregistered rule: ${id}`);
      }
      if (selectedIds.has(id)) {
        throw new Error(`Duplicate enabled rule ID: ${id}`);
      }
      selectedIds.add(id);
    }

    return Object.freeze(rules.filter(({ id }) => selectedIds.has(id)));
  }

  function execute(inputs, enabledIds, recovery) {
    const selected = selectRules(enabledIds);
    if (selected.length === 0) {
      return [];
    }
    const context = createAnalysisContext(inputs);
    if (!recovery) {
      return selected.flatMap((rule) => rule.run(context));
    }
    const results = [];
    for (const rule of selected) {
      let candidates;
      try {
        candidates = rule.run(context);
      } catch (error) {
        reportRuleFailure(rule, error, context, recovery.diagnostics);
        continue;
      }
      try {
        for (const finding of recovery.buildBatch(candidates, results.length + 1)) {
          results.push(finding);
        }
      } catch (error) {
        if (!(error instanceof InvalidFindingCandidateError)) {
          throw error;
        }
        reportRuleFailure(rule, error, context, recovery.diagnostics);
      }
    }
    return results;
  }

  return Object.freeze({ getRule, listRules: () => rules, selectRules, execute });
}

module.exports = { createRuleRegistry };
