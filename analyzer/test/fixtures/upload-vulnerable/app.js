const app = require('express')();
const multer = require('multer');

const options = { dest: 'fixture-only-upload-storage', limits: { fileSize: 1024, files: 2 } };
const uploads = multer(options).single('document');
function done(request, response) { response.json({ accepted: true }); }
app.post('/documents', uploads, uploads, done);
app.post('/archive', uploads, done);

const disk = multer.diskStorage({ destination: 'fixture-only-upload-storage' });
const allow = (_request, _file, callback) => callback(null, true);
app.post('/batch', multer({ storage: disk, fileFilter: allow }).array('documents', 2), done);

throw new Error('Static fixture must never execute');
