const express = require('express');
const { readFile, writeFile } = require('node:fs');
const path = require('node:path').posix;

const app = express();
app.get('/files', (request, response) => {
  const file = request.query.preview === 'yes' ? '/srv/fixtures/preview.txt' : '/srv/fixtures/main.txt';
  response.download(file, request.query.label);
  writeFile(file, request.query.content, () => {});
  const checked = path.resolve(request.query.name);
  const relative = path.relative('/srv/fixtures', checked);
  if ((!relative.startsWith('..') && !path.isAbsolute(relative)) && process.platform === 'linux') {
    readFile(checked, () => {});
  }
  const unrelated = { readFile(value) { return value; }, sendFile(value) { return value; } };
  unrelated.readFile(request.query.name);
  unrelated.sendFile(request.query.name);
});
