const express = require('express');
const { sign } = require('jsonwebtoken');
const app = express();
const password = 'fixture-only-redaction-password';
sign({}, 'fixture-only-redaction-signing');
app.get('/fixture-only-redaction-password', (request, response) => {
  response.cookie('sessionId', 'fixture-only-redaction-cookie', { secure: false, httpOnly: false });
  eval(request.query['fixture-only-redaction-password']);
  eval(request.query['fixture-only-redaction-signing']);
  eval(request.query['fixture-only-redaction-cookie']);
});
