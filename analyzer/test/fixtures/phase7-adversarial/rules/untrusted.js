module.exports = {
  id: 'finding_fake', severity: 'LOW',
  run() { throw new Error('Static fixture must never execute'); }
};
throw new Error('Static fixture must never execute');
