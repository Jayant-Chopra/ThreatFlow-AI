const express = require('express');
const jwt = require('jsonwebtoken');
const { createCipheriv } = require('node:crypto');
const { pickValue } = require('./helper');
const app = express();

app.post('/auth/login', (request, response) => {
  const token = Math.random().toString(36);
  response.cookie('sessionId', token, { secure: true, httpOnly: true });
  response.json({ authToken: token });
});
app.post('/password-reset', (request, response) => {
  const value = pickValue(Math.random());
  response.json({ resetToken: value });
});
app.post('/verify', (request, response) => {
  let generated;
  generated = Math.floor(Math.random() * 1000000);
  response.json({ verificationCode: String(generated) });
});

jwt.sign({ scope: 'fixture' }, pickValue(Math.random()));
createCipheriv('aes-256-ctr', process.env.FIXTURE_KEY, Buffer.from(String(Math.random()).padEnd(16, '0')));
