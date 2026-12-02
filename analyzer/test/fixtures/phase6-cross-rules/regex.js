const app = require('express')();
const pattern = '^(x|xx)+$';

app.post('/check', (request, response) => {
  const text = request.body.text;
  const alias = text;
  if (typeof alias === 'string' && alias.length <= 8) response.status(200);
  const first = /^(y+)+$/.test(alias);
  const second = new RegExp(pattern).exec(text);
  Number.parseInt(text, 10);
  response.json({ first, second });
});

throw new Error('Static fixture must never execute');
