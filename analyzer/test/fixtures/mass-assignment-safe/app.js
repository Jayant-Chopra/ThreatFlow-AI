const app = require('express')();
const mongoose = require('mongoose');
const Record = mongoose.model('FixtureRecord', new mongoose.Schema({ displayName: String }));

function permittedFields(input) {
  const { displayName } = input;
  return { displayName };
}

app.post('/records', (request, response) => {
  const { displayName } = request.body;
  Record.create({ displayName });
  const selected = permittedFields(request.body);
  Record.updateOne({ displayName: 'fixture' }, { $set: { ...selected } });
  const field = request.body.field === 'displayName' ? 'displayName' : 'description';
  Record.findOneAndUpdate({ displayName: 'fixture' }, { [field]: request.body.value });
  Record.updateOne({ displayName: 'fixture' }, { displayName }, request.body.options);
  const local = { create(value) { return value; }, updateOne(filter, update) { return update; } };
  local.create(request.body);
  local.updateOne({}, request.body);
  response.json({ status: 'fixture' });
});

throw new Error('Static fixture must never execute');
