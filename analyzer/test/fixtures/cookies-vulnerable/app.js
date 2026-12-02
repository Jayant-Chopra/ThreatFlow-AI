const express = require('express');
const session = require('express-session');

const app = express();
const cookieOptions = { secure: false, httpOnly: false, sameSite: 'none' };
const optionsAlias = cookieOptions;
app.use(session({ secret: ['fixture-only-session-value'], cookie: optionsAlias }));
app.use(session({ secret: process.env.FIXTURE_SECRET }));

app.get('/fixture', (request, response) => {
  const reply = response;
  reply.cookie('authToken', 'fixture-only-cookie-value', { sameSite: 'none' });
  reply.cookie('sessionId', request.query.session, { secure: true, httpOnly: false, sameSite: 'lax' });
  return request.query['fixture-only-cookie-value'] ?? request.query['fixture-only-session-value'];
});
