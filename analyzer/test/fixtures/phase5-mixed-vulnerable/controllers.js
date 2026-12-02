const database = require('mysql2').createPool({});
const { exec } = require('node:child_process');
const { readFile } = require('node:fs/promises');
const records = require('mongoose').model('Fixture', {});
const { copy } = require('./helper');

function search(request, response) {
  const lookup = request.query.lookup;
  database.query('SELECT ' + lookup);
  fetch(copy(lookup));
  exec(request.query.command);
  readFile(copy(request.query.file));
}

function display(request, response) {
  eval(request.body.expression);
  response.redirect(302, request.body.destination);
  response.type('html').send(`<p>${copy(request.body.message)}</p>`);
  records.findOne(request.body.filter);
}

module.exports = { search, display };
