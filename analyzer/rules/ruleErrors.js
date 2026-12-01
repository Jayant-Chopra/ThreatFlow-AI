class RuleIncompleteError extends Error {
  constructor(file) {
    super('Rule analysis could not be completed.');
    this.file = file;
  }
}

class InvalidFindingCandidateError extends Error {
  constructor(message, file) {
    super(message);
    this.file = file;
  }
}

module.exports = { RuleIncompleteError, InvalidFindingCandidateError };
