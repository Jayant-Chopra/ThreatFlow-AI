const express = require('express');
const database = require('mysql2').createPool({});
const { spawn } = require('node:child_process');
const { readFile } = require('node:fs/promises');
const records = require('mongoose').model('Fixture', {});
const escapeHtml = require('escape-html');

const app = express();
app.get('/search', (request, response) => {
  const options = { label: request.query.label, url: 'https://example.invalid/fixture' };
  database.execute('SELECT ?', [options.label]);
  spawn('fixture', [options.label], { shell: false });
  fetch(options.url, { headers: { label: options.label } });
  readFile('/srv/fixture/static.txt');
  eval('1');
  const unrelated = { exec(value) { return value; }, findOne(value) { return value; } };
  unrelated.exec(options.label);
  unrelated.findOne(options.label);
  if (typeof options.label === 'string') {
    const label = String(options.label);
    records.findOne({ label });
  }
  const destination = request.query.destination;
  if (destination === '/home') response.redirect(destination);
});
app.post('/display', (request, response) => {
  response.type('html').send(`<p>${escapeHtml(request.body.message)}</p>`);
});
