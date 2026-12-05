const app = require('express')();

function update(key) {
  const target = Object.prototype;
  target[key] = 'fixture';
}

app.post('/fixture', (request, response) => {
  const key = request.body.field;
  update(key);
  Object.assign(Object.prototype, { [key]: 'fixture', [key]: 'same key' });
  response.json({ status: 'fixture' });
});

throw new Error('Static fixture must never execute');
