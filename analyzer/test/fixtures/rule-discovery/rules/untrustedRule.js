throw new Error('Scanned rule-like modules must not execute.');

module.exports = {
  id: 'REDOS',
  detectionMethod: 'ADVANCED',
  run() {
    throw new Error('Scanned rule-like modules must not be registered.');
  }
};
