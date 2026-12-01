const express = require('express');
const { readFileSync: read } = require('node:fs');
const { rename } = require('node:fs/promises');
const path = require('node:path');
const { copy } = require('./filePath');

const app = express();
app.get('/files', (request, response) => {
  const { name } = request.query;
  read(name);
  read('/srv/fixtures/' + name);
  const selected = path.normalize(copy(name));
  const first = selected;
  const second = selected;
  const file = request.query.first ? first : second;
  rename('/srv/fixtures/fixed.txt', file);
  response.sendFile(selected);
  response.download('/srv/fixtures/fixed.txt', 'fixture.txt', { root: request.query.root });
});
