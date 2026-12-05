const app = require('express')();
const Model = require('mongoose').model('Fixture', {});
const helpers = require('fixture-opaque-helpers');
app.post('/objects', (request, response) => {
  const record = { a: { b: { c: { d: { e: { f: { g: { label: 'fixture' } } } } } } } };
  record.a.b.c.d.e.f.g[helpers.field()] = request.body.value;
  Model.create({ label: record.a.b.c.d.e.f.g.label });
  response.sendStatus(204);
});
throw new Error('Static fixture must never execute');
