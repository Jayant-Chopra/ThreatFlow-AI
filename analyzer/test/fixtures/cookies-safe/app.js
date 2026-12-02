const express = require('express');
const makeSession = require('express-session');

const app = express();
const config = { secret: process.env.FIXTURE_SECRET, cookie: { secure: true, sameSite: 'none' } };
app.use(makeSession(config));
app.use(makeSession({
  secret: process.env.FIXTURE_SECRET,
  cookie: { secure: process.env.FIXTURE_SECURE === 'yes', httpOnly: true }
}));
app.use(makeSession({ secret: process.env.FIXTURE_SECRET, cookie: { secure: 'auto' } }));

app.get('/fixture', (request, response) => {
  response.cookie('sessionId', request.query.session, { secure: true, httpOnly: true, sameSite: 'strict' });
  response.cookie('authToken', request.query.session, { secure: true, httpOnly: true, sameSite: 'none' });
  response.cookie('theme', 'dark');
  response.cookie('session', request.query.session, getRuntimeOptions());
  const pretend = { cookie(name, value) { return value; } };
  pretend.cookie('session', request.query.session);
  {
    const response = pretend;
    response.cookie('session', request.query.session);
  }
});
