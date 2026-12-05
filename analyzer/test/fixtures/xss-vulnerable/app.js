const express = require('express');
const escapeHtml = require('escape-html');
const { copy } = require('./message');

const app = express();
app.get('/message', (request, response) => {
  const reply = response;
  const message = copy(request.query.message);
  reply.type('html').send('<p>' + message + '</p>');
  reply.type('text/html; charset=utf-8').send(`<p>${message}</p>`);
  const clean = (value) => value;
  reply.type('html').send(clean(message));
  const encoded = escapeHtml(message);
  reply.type('html').send(`<a href="${encoded}">example</a>`);
});
