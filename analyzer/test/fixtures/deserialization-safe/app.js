const app = require('express')();
const yaml = require('js-yaml');
const { all: extraTypes } = require('js-yaml-js-types');

app.post('/documents', (request, response) => {
  const document = request.body.document;
  const data = JSON.parse(document);
  const restricted = yaml.load(document, { schema: yaml.JSON_SCHEMA });
  const unspecified = yaml.load(document);
  const unresolved = yaml.load(document, { schema: request.app.locals.schema });
  const opaque = yaml.load(document, { schema: yaml.DEFAULT_SCHEMA.extend(request.app.locals.types) });
  const fixed = yaml.load('fixture: INERT_SERIALIZED_FIXTURE_TOKEN', {
    schema: yaml.DEFAULT_SCHEMA.extend(extraTypes)
  });
  const local = { load(value) { return value; }, deserialize(value) { return value; } };
  local.load(document, { schema: yaml.DEFAULT_SCHEMA.extend(extraTypes) });
  local.deserialize(document);
  function readShadowed(yaml) {
    return yaml.load(document, { schema: yaml.DEFAULT_SCHEMA.extend(extraTypes) });
  }
  readShadowed(local);
  response.json({ data, restricted, unspecified, unresolved, opaque, fixed });
});

throw new Error('Static fixture must never execute');
