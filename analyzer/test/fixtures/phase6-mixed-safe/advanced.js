const app = require('express')();
const multer = require('multer');
const yaml = require('js-yaml');
const Model = require('mongoose').model('Fixture', {});

app.post('/advanced', (request, response) => {
  const record = Object.create(null);
  record[request.body.field] = 'fixture';
  /^(x|y)+$/.test(request.body.text);
  Model.updateOne({ category: 'fixture' }, { $set: { label: request.body.label } });
  yaml.load(request.body.document, { schema: yaml.JSON_SCHEMA });
  response.json({ accepted: true });
});
app.post('/receive', multer({ dest: 'fixture-storage', fileFilter: (_r, _f, cb) => cb(null, false) })
  .single('document'), (request, response) => response.sendStatus(204));
throw new Error('Static fixture must never execute');
