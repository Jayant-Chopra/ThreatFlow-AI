const express = require('express');
const escapeHtml = require('escape-html');

const app = express();
app.get('/message', (request, response) => {
  const message = request.query.message;
  const encode = escapeHtml;
  response.type('html').send('<p>fixed example</p>');
  response.type('html').send(encode(message));
  response.type('html').send(`<p>${encode(message)}</p>`);
  response.json({ message });
  response.type('text/plain').send(message);
  response.send(message);
  response.render('example', { message });
  const unrelated = { type() { return this; }, send(value) { return value; } };
  unrelated.type('html').send(message);
  {
    const response = unrelated;
    response.type('html').send(message);
  }
});
