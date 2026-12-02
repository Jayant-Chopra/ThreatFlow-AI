const app = require('express')();

app.post('/check', (request, response) => {
  const text = request.body.text;
  const fixed = /^(x+)+$/.test('fixture');
  const ordinary = /^(x|y)+$/.test(text);
  if (typeof text === 'string' && text.length <= 8) /^(y+)+$/.test(text);
  const constructedOnly = new RegExp('^(x+)+$');
  const dynamic = new RegExp(text).test(text);
  const local = { test(value) { return Boolean(value); } };
  local.test(text);
  function check(RegExp) {
    return new RegExp('^(x+)+$').test(text);
  }
  response.json({ fixed, ordinary, constructedOnly, dynamic });
});

throw new Error('Static fixture must never execute');
