const app = require('express')();
const yaml = require('js-yaml');
const { load: parseDocument } = require('js-yaml');
const { all: extraTypes } = require('js-yaml-js-types');

function readDocument(input) {
  const schema = yaml.DEFAULT_SCHEMA.extend(extraTypes);
  const options = { schema };
  return parseDocument(input, options);
}

app.post('/documents', (request, response) => {
  const document = request.body.document;
  const alias = document + '\n# INERT_SERIALIZED_FIXTURE_TOKEN';
  const first = readDocument(alias);
  const second = yaml.load(request.body.otherDocument, { schema: yaml.DEFAULT_SCHEMA.extend(extraTypes) });
  const code = new Function(request.body.script);
  response.json({ first, second, type: typeof code });
  readDocument(alias);
});

throw new Error('Static fixture must never execute');
