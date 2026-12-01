const express = require('express');
const { MongoClient } = require('mongodb');
const mongoose = require('mongoose');

const app = express();
const client = new MongoClient('mongodb://example.invalid');
const collection = client.db('fixture').collection('records');
const model = mongoose.model('Fixture', {});

app.post('/records', (request, response) => {
  collection.findOne({ status: 'published' }, { projection: request.body.projection });
  model.updateOne({ status: 'draft' }, request.body.update);
  const { label, count } = request.body;
  if (typeof label === 'string') {
    const filter = { label, count: Number(count) };
    collection.findOne(filter);
  }
  model.find({ label: { $eq: String(label) } });
  const local = { findOne(value) { return value; } };
  local.findOne(request.body.filter);
  unknownCollection.find(request.body.filter);
  response.json({ ok: true });
});
