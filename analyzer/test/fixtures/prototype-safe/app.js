const app = require('express')();

app.post('/fixture', (request, response) => {
  const key = request.body.field;
  const record = Object.create(null);
  record[key] = 'fixture';
  if (key === 'displayName') record.displayName = request.body.value;
  Object.assign(record, { [key]: 'fixture' });
  const local = { assign(target, source) { return source; } };
  local.assign(record, { [key]: 'fixture' });
  if (key === 'displayName') Object.prototype[key] = 'fixture';
  Object.prototype.displayName = request.body.value;
  Object.assign(Object.prototype, { displayName: request.body.value });
  const unknownMerge = require('fixture-merge');
  unknownMerge(record, { [key]: 'fixture' });
  function localWrite(Object) {
    Object.prototype[key] = 'fixture';
  }
  localWrite({ prototype: record });
  response.json({ status: 'fixture' });
});

throw new Error('Static fixture must never execute');
