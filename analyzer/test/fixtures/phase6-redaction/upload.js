const app = require('express')();
const multer = require('multer');
app.post('/redaction-upload', multer({ dest: 'fixture-only-redaction-password' }).single('document'), (request, response) => {
  response.sendStatus(204);
});
throw new Error('Static fixture must never execute');
