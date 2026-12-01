const express = require('express');
const { copy } = require('./destination');

const app = express();
app.get('/continue', (request, response) => {
  const reply = response;
  const { next } = request.query;
  const destination = copy(next);
  reply.redirect(destination);
  if (destination.startsWith('/')) {
    reply.redirect(303, destination);
  }
  if (destination === '/account') {
    response.type('text');
  }
  const first = destination;
  const second = destination;
  reply.redirect(request.query.useFirst ? first : second);
});
