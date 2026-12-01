const express = require('express');
const database = require('mysql2').createPool({});
const { spawn } = require('node:child_process');
const { readFile } = require('node:fs/promises');
const records = require('mongoose').model('Fixture', {});
const escapeHtml = require('escape-html');
const jwt = require('jsonwebtoken');
const { randomBytes, createHmac } = require('node:crypto');
const https = require('node:https');

const app = express();
const apiKey = process.env.FIXTURE_API_KEY;
https.get({ hostname: 'example.invalid', rejectUnauthorized: true });
app.post('/login', (request, response) => {
  const options = { label: request.query.label, url: 'https://example.invalid/fixture' };
  database.execute('SELECT ?', [options.label]);
  spawn('fixture', [options.label], { shell: false });
  fetch(options.url, { headers: { label: options.label } });
  readFile('/srv/fixture/static.txt');
  eval('1');
  const label = String(options.label);
  records.findOne({ label });
  const destination = request.query.destination;
  if (destination === '/home') response.redirect(destination);
  request.auth = jwt.verify(request.headers.authorization, process.env.FIXTURE_KEY, { algorithms: ['RS256'] });
  createHmac('sha256', apiKey);
  const sessionId = randomBytes(32).toString('hex');
  response.cookie('sessionId', sessionId, { secure: true, httpOnly: true, sameSite: 'lax' });
  response.json({ authToken: sessionId });
});
app.get('/display', (request, response) => {
  response.type('html').send(`<p>${escapeHtml(request.query.message)}</p>`);
});
app.use((problem, request, response, next) => {
  console.error(problem);
  response.status(500).json({ message: 'Operation failed.' });
});
