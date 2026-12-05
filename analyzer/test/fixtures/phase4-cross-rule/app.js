const express = require('express');
const escapeHtml = require('escape-html');
const { exec } = require('node:child_process');

const app = express();
app.get('/combine', (request, response) => {
  const input = request.query.label;
  const encoded = escapeHtml(input);
  response.type('html').send(encoded);
  eval(encoded); exec(request.query.command);
  const first = input;
  const second = input;
  response.redirect(request.query.choice ? first : second);
});
