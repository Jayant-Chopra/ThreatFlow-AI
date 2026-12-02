const express = require('express');
const app = express();
const password = 'fixture-only-partial-secret';
app.get('/fixture', (request, response) => {
  response.redirect(request.query.destination);
});
