const express = require('express');
const jwt = require('jsonwebtoken');
const { decode: inspect, verify: check } = require('jsonwebtoken');
const app = express();

app.use((request, response, next) => {
  const claims = inspect(request.headers.authorization);
  const identity = claims;
  request.auth = identity;
  if (claims.role === 'admin') return next();
});

app.get('/fixture', (request, response) => {
  const algorithms = ['none'];
  const options = { algorithms };
  check(request.query.token, null, options);
  inspect('fixture-only-jwt-marker');
  jwt.sign({}, 'fixture-only-signing-material');
  return request.query['fixture-only-jwt-marker'] ?? request.query['fixture-only-signing-material'];
});
