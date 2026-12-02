const app = require('express')();
const multer = require('multer');
const fs = require('node:fs');
app.post('/files', multer({ dest: 'fixture-storage' }).single('document'), (request, response) => {
  fs.readFileSync(request.query.file);
  response.sendStatus(204);
});
throw new Error('Static fixture must never execute');
