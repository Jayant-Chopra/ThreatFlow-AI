const express = require('express');
const app = express();

app.get('/fixture', (request, response) => {
  try {
    performOperation();
  } catch (problem) {
    console.error(problem.stack);
    if (process.env.NODE_ENV === 'development') {
      return response.status(500).send(problem.stack);
    }
    const report = { private: problem.message, public: 'Operation failed.' };
    response.status(500).json({ message: report.public });
    response.json(problem);
    const fake = { send(value) { return value; } };
    fake.send(problem.stack);
    {
      const response = fake;
      response.send(problem.message);
    }
  }
  const validation = { message: 'A display name is required.' };
  response.status(400).json({ message: validation.message });
});
