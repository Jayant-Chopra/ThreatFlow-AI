const app = require('express')();
const multer = require('multer');
const fs = require('node:fs');
const external = require('fixture-upload-policy');
function done(request, response) { response.json({ accepted: true }); }

app.post('/disabled', multer({ dest: 'fixture', fileFilter: (_req, _file, cb) => cb(null, false) }).any(), done);
app.post('/metadata-only', multer({ dest: 'fixture', fileFilter(req, file, cb) {
  cb(null, file.mimetype === 'text/plain' && file.originalname.endsWith('.txt'));
} }).single('document'), done);
app.post('/limits', multer({ dest: 'fixture', limits: { files: 0 } }).any(), done);
app.post('/custom-storage', multer({ storage: external.storage }).single('document'), done);
app.post('/opaque-filter', multer({ dest: 'fixture', fileFilter: external.filter }).single('document'), done);
app.post('/memory', multer({ storage: multer.memoryStorage() }).single('document'), (request, response) => {
  if (!request.file || !request.file.buffer.equals(Buffer.from('fixed fixture bytes'))) return response.sendStatus(400);
  fs.writeFileSync('fixture-output.txt', request.file.buffer);
  response.sendStatus(204);
});

const unrelated = { single() { return done; } };
app.post('/unrelated', unrelated.single('document'), done);
function fakeRoute(router) {
  router.post('/not-express', multer({ dest: 'fixture' }).single('document'), done);
}

throw new Error('Static fixture must never execute');
