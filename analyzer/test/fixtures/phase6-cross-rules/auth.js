const express = require('express');
const app = express();
app.get('/fixture', (request, response) => {
  const apiKey = 'fixture-only-cross-secret'; eval(request.query.code);
  const input = request.query.destination;
  const first = input;
  const second = input;
  response.redirect(request.query.choice ? first : second);
  response.cookie('sessionId', request.query.session, { secure: false, httpOnly: false });
});
