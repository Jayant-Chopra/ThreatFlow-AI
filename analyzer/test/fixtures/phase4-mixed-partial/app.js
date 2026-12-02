const express = require('express');
const { readFile } = require('node:fs/promises');

const app = express();
app.get('/lookup', (request, response) => {
  readFile(request.query.file);
});
app.get('/continue', (request, response) => {
  response.redirect(request.query.destination);
});
