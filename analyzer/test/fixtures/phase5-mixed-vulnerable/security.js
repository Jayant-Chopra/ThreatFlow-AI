const express = require('express');
const jwt = require('jsonwebtoken');
const { createHash } = require('node:crypto');
const { request } = require('node:https');

const app = express();
const password = 'fixture-only-mixed-secret';
request({ hostname: 'example.invalid', rejectUnauthorized: false });
app.post('/login', (incoming, response) => {
  createHash('md5').update(password);
  response.cookie('sessionId', incoming.query.session, { secure: false, httpOnly: false });
  incoming.auth = jwt.decode(incoming.headers.authorization);
  response.json({ authToken: String(Math.random()) });
});
app.use((problem, incoming, response, next) => {
  response.status(500).json({ message: problem.message });
});
