const express = require('express');
const { spawn } = require('node:child_process');
const { copy } = require('./helper');

const app = express();

app.get('/fixture', (request, response) => {
  const { label } = request.query;
  const value = copy(label);
  spawn('fixture', [value], { shell: true });
  spawn('fixture', [value], { shell: false });
  response.redirect(request.query.destination);
});
