const express = require('express');
const { randomBytes, randomUUID, randomInt } = require('node:crypto');
const app = express();

app.get('/animation', (request, response) => {
  const resetToken = Math.random();
  response.json({ resetToken, jitter: Math.random(), nonce: Math.random() });
});
app.post('/login', (request, response) => {
  const token = randomUUID();
  response.cookie('sessionId', token, { secure: true, httpOnly: true });
  response.json({ authToken: randomBytes(32).toString('hex') });
});
app.post('/password-reset', (request, response) => {
  const Math = { random: () => request.query.value };
  response.json({ resetToken: Math.random() });
});
app.post('/verify', (request, response) => {
  const localRandom = () => request.query.value;
  response.json({ verificationCode: randomInt(100000), otp: localRandom() });
  response.json({ verificationCode: opaqueGenerator() });
  response.json({ decorativeId: Math.random() });
});
