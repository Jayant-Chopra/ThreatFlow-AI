const express = require('express');
const multer = require('multer');
const yaml = require('js-yaml');
const { all } = require('js-yaml-js-types');
const Model = require('mongoose').model('Fixture', {});

const app = express();
app.post('/advanced', (request, response) => {
  Object.prototype[request.body.field] = 'fixture';
  /^(y+)+$/.test(request.body.text);
  Model.create(request.body.record);
  yaml.load(request.body.document, { schema: yaml.DEFAULT_SCHEMA.extend(all) });
  response.json({ accepted: true });
});
app.post('/receive', multer({ dest: 'fixture-storage' }).single('document'), (request, response) => response.sendStatus(200));
throw new Error('Static fixture must never execute');
