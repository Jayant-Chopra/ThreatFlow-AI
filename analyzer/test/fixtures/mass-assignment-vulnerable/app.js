const app = require('express')();
const mongoose = require('mongoose');
const schema = new mongoose.Schema({ displayName: String, category: String }, { strict: true });
const Record = mongoose.model('FixtureRecord', schema);

function payload(input) {
  return { ...input, ...input, source: 'fixture' };
}

function validateShape(value) {
  return typeof value === 'object' && value !== null;
}

app.post('/records', (request, response) => {
  const body = request.body;
  const alias = body;
  Record.create(alias);
  if (validateShape(alias)) Record.updateOne({ category: 'fixture' }, { $set: payload(alias) });
  const { changes } = request.body;
  Record.findOneAndUpdate(request.body.filter, changes);
  const field = request.body.field;
  Object.prototype[field] = 'fixture';
  Record.updateOne({ category: 'fixture' }, { [field]: 'fixture' });
  response.json({ status: 'fixture' });
});

throw new Error('Static fixture must never execute');
