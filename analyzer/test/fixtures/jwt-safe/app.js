const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();

app.get('/fixture', (request, response) => {
  const input = request.query.token;
  const display = jwt.decode(input);
  response.json({ hint: display?.sub });
  request.auth = jwt.verify(input, process.env.FIXTURE_VERIFICATION_KEY, { algorithms: ['RS256'] });
  jwt.verify(input, process.env.FIXTURE_VERIFICATION_KEY);
  jwt.verify(input, getRuntimeKey(), getRuntimeOptions());
  jwt.verify(input, getRuntimeKey(), { algorithms: ['none'] });
  jwt.sign({ purpose: 'fixture' }, process.env.FIXTURE_SIGNING_KEY);
  const local = { decode(value) { return value; }, verify(value) { return value; } };
  request.user = local.decode(input);
  {
    const jwt = local;
    request.auth = jwt.decode(input);
    jwt.verify(input, null, { algorithms: ['none'] });
  }
});
