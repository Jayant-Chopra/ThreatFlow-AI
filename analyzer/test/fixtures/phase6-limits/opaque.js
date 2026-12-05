const app = require('express')();
const yaml = require('js-yaml');
const multer = require('multer');
const policy = require('fixture-opaque-policy');
app.post('/opaque', multer({ dest: 'fixture-storage', fileFilter: policy.filter }).single('document'), (request, response) => {
  yaml.load(request.body.document, { schema: policy.schema });
  response.sendStatus(204);
});
throw new Error('Static fixture must never execute');
