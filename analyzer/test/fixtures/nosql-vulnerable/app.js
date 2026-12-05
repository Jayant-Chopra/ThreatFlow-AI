const express = require('express');
const { MongoClient } = require('mongodb');
const mongoose = require('mongoose');
const { copy } = require('./filter');

const app = express();
const client = new MongoClient('mongodb://example.invalid');
const collection = client.db('fixture').collection('records');
const model = mongoose.model('Fixture', {});

app.post('/records', (request, response) => {
  collection.findOne(request.body.filter);
  const { value, property, other } = request.body;
  const filter = { label: copy(value), category: other, alias: value };
  const alias = filter;
  model.find(alias);
  const keyed = { [String(property)]: 'fixture' };
  collection.findOne(keyed);
  const assigned = {};
  assigned[String(property)] = 'fixture';
  model.deleteOne(assigned);
  model.find({ label: { $regex: String(other) } });
  response.json({ ok: true });
});
