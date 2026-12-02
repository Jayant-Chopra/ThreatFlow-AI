const express = require('express');
const app = express();

app.get('/fixture', (request, response) => {
  try {
    throw new Error('fixture-only-internal-error /srv/fixture/fake');
  } catch (problem) {
    response.status(500).send(problem.stack);
    const alias = problem;
    const report = { details: alias.message };
    response.json(report);
    let detail;
    detail = alias.message;
    response.send(`Request failed: ${detail}`);
  }
  return request.query['fixture-only-internal-error /srv/fixture/fake'];
});

app.use((databaseError, request, response, next) => {
  const reply = response;
  reply.json({ detail: databaseError.sqlMessage, code: databaseError.code });
});
