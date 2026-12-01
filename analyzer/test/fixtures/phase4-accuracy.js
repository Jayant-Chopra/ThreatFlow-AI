// Manually labeled before running the analyzer. Each snippet is parsed as text.
// The harness supplies a verified Express handler with request and response.
module.exports = {
  SQL_INJECTION: {
    setup: "const db = require('mysql2').createPool({}); const pg = new (require('pg').Client)();",
    cases: [
      ['raw', true, 'db.query(request.query.value);', 'The request supplies the whole SQL statement.'],
      ['concat', true, "db.query('SELECT ' + request.query.value);", 'Concatenation inserts input into SQL text.'],
      ['template', true, 'db.query(`SELECT ${request.body.value}`);', 'Interpolation builds statement text.'],
      ['options', true, 'pg.query({text: request.body.value, values: []});', 'Input controls PostgreSQL statement text.'],
      ['helper', true, 'const pass = value => value; db.execute(pass(request.query.value));', 'The helper returns untrusted statement text.'],
      ['fixed', false, "db.query('SELECT 1');", 'The query is fixed.'],
      ['mysql-binding', false, "db.execute('SELECT ?', [request.query.value]);", 'The value occupies a bound slot.'],
      ['pg-binding', false, "pg.query({text: 'SELECT $1', values: [request.body.value]});", 'The value stays in the PostgreSQL binding array.'],
      ['lookalike', false, 'const util = {query(value) { return value; }}; util.query(request.query.value);', 'The local method does not run SQL.'],
      ['overwrite', false, "let statement = request.query.value; statement = 'SELECT 1'; db.query(statement);", 'A fixed assignment replaces the input.'],
      ['opaque', null, 'db.query(external(request.query.value));', 'The transformation return is unavailable.']
    ]
  },
  COMMAND_INJECTION: {
    setup: "const {exec, execSync, spawn, spawnSync} = require('node:child_process');",
    cases: [
      ['direct', true, 'exec(request.query.value);', 'The shell command is request-controlled.'],
      ['sync', true, 'execSync(request.body.value);', 'The synchronous shell command is request-controlled.'],
      ['alias', true, 'const run = exec; run(request.query.value);', 'A proven alias invokes the shell API.'],
      ['shell-array', true, "spawn('fixture', [request.query.value], {shell:true});", 'Shell mode interprets the array.'],
      ['sync-shell-array', true, "spawnSync('fixture', [request.body.value], {shell:true});", 'The synchronous shell mode interprets the array.'],
      ['constant', false, "exec('fixture');", 'The command is fixed.'],
      ['direct-array', false, "spawn('fixture', [request.query.value], {shell:false});", 'The explicit direct array lacks shell interpretation.'],
      ['default-array', false, "spawnSync('fixture', [request.query.value]);", 'The default execution uses direct arguments.'],
      ['lookalike', false, '{ const exec = value => value; exec(request.query.value); }', 'The shadowed identifier is a local function.'],
      ['overwritten', false, "let value = request.query.value; value = 'fixture'; execSync(value);", 'Only the fixed replacement reaches the process API.'],
      ['opaque-options', null, "spawn('fixture', [request.query.value], getOptions());", 'Shell mode cannot be determined.']
    ]
  },
  CODE_EXECUTION: {
    setup: '',
    cases: [
      ['eval', true, 'eval(request.body.value);', 'The request supplies executable text.'],
      ['alias-value', true, 'const value = request.query.value; eval(value);', 'The stored value is still executable text.'],
      ['function-call', true, 'Function(request.body.value);', 'The request supplies the function body.'],
      ['constructor', true, 'new Function("arg", request.query.value);', 'The final argument supplies the function body.'],
      ['conversion', true, 'const pass = value => value; eval(String(pass(request.query.value)));', 'Conversion and a helper preserve executable text.'],
      ['constant', false, "eval('1');", 'The evaluated expression is fixed.'],
      ['shadow', false, 'const Function = value => value; Function(request.query.value);', 'The lexical binding does not evaluate code.'],
      ['overwrite', false, "let value = request.query.value; value = '1'; new Function(value);", 'The body is replaced with a fixed value.'],
      ['unrelated', false, 'const identity = value => value; identity(request.body.value);', 'The helper does not evaluate its input.'],
      ['independent-field', false, "const item = { label: request.query.value, code: '1' }; eval(item.code);", 'The evaluated field is fixed.'],
      ['opaque-return', null, 'eval(external(request.query.value));', 'The return value is unmodeled.']
    ]
  },
  OPEN_REDIRECT: {
    setup: '',
    cases: [
      ['direct', true, 'response.redirect(request.query.value);', 'Input controls the redirect destination.'],
      ['status', true, 'response.redirect(302, request.body.value);', 'The second argument controls the destination.'],
      ['helper', true, 'const pass = value => value; const reply = response; reply.redirect(pass(request.query.value));', 'A verified response alias receives a helper result.'],
      ['prefix', true, "const value = request.query.value; if (value.startsWith('/')) response.redirect(value);", 'A prefix check does not establish an exact local destination.'],
      ['outside-guard', true, "const value = request.query.value; if (value === '/home') response.type('text'); response.redirect(value);", 'The redirect executes outside the guard.'],
      ['fixed', false, "response.redirect('/home');", 'The destination is fixed.'],
      ['guarded', false, "const value = request.query.value; if (value === '/home') response.redirect(value);", 'The branch restricts the value to one local path.'],
      ['selection', false, "response.redirect(request.query.value ? '/home' : '/help');", 'Both alternatives are fixed local destinations.'],
      ['lookalike', false, 'const log = {redirect(value) { return value; }}; log.redirect(request.query.value);', 'A local method does not redirect HTTP.'],
      ['independent-field', false, "const item = { label: request.query.value, url: '/home' }; response.redirect(303, item.url);", 'The destination property is independent.'],
      ['dynamic-overload', null, 'response.redirect(getStatus(), request.query.value);', 'The dynamic overload is outside the modeled signatures.']
    ]
  },
  PATH_TRAVERSAL: {
    setup: "const fs = require('node:fs'); const {rename} = require('node:fs/promises'); const path = require('node:path');",
    cases: [
      ['direct', true, 'fs.readFileSync(request.query.value);', 'Input controls the file path.'],
      ['normalized', true, 'fs.readFile(path.normalize(request.query.value), () => {});', 'Normalization alone does not restrict file selection.'],
      ['rename', true, "rename('/srv/fixture/file', request.body.value);", 'Input controls the rename destination.'],
      ['send-file', true, 'response.sendFile(request.query.value);', 'Input controls the served file path.'],
      ['download-root', true, "response.download('/srv/fixture/file', 'fixture', {root: request.query.value});", 'The root option is untrusted.'],
      ['fixed', false, "fs.readFileSync('/srv/fixture/file');", 'The path is fixed.'],
      ['write-content', false, "fs.writeFileSync('/srv/fixture/file', request.body.value);", 'Input occupies only the content argument.'],
      ['download-name', false, "response.download('/srv/fixture/file', request.query.value);", 'Input occupies the attachment label.'],
      ['selection', false, "fs.unlink(request.query.value ? '/srv/fixture/a' : '/srv/fixture/b', () => {});", 'File selection is bounded to fixed paths.'],
      ['lookalike', false, 'const archive = {readFile(value) { return value; }}; archive.readFile(request.query.value);', 'The local method does not read files.'],
      ['runtime-link', null, "fs.readFileSync('/srv/fixture/link');", 'Whether the path resolves through a runtime symlink is unavailable.']
    ]
  },
  SSRF: {
    setup: "const https = require('node:https'); const axios = require('axios'); const {request: send} = require('undici');",
    cases: [
      ['fetch', true, 'fetch(request.query.value);', 'Input determines the outbound URL.'],
      ['node-options', true, 'const config = { hostname: request.query.value }; https.get(config);', 'A modeled option controls the hostname.'],
      ['axios-object', true, 'axios.request({url: request.body.value});', 'Input controls the Axios URL.'],
      ['axios-base', true, "axios.get('/fixture', {baseURL: request.query.value});", 'Input controls the base of a relative request.'],
      ['parsed', true, 'send(new URL(request.query.value));', 'Parsing preserves control of the destination.'],
      ['fixed', false, "fetch('https://example.invalid/fixture');", 'The origin and path are literal in source.'],
      ['body', false, "axios.post('https://example.invalid', {value: request.body.value});", 'Only the body is affected.'],
      ['headers', false, "https.get({hostname: 'example.invalid', headers: {label: request.query.value}});", 'Only a non-routing test header is affected.'],
      ['selection', false, "fetch(request.query.value ? 'https://example.invalid/a' : 'https://example.invalid/b');", 'Both endpoints are fixed.'],
      ['lookalike', false, 'const fetch = value => value; fetch(request.query.value);', 'A shadowed helper performs no request.'],
      ['dns', null, "fetch('https://example.invalid/fixture');", 'Runtime DNS and redirect behavior are outside static evidence.']
    ]
  },
  XSS: {
    setup: "const encode = require('escape-html');",
    cases: [
      ['raw', true, "response.type('html').send(request.query.value);", 'Request text is emitted as the HTML body.'],
      ['concat', true, "response.type('html').send('<p>' + request.query.value + '</p>');", 'An unencoded value enters HTML text.'],
      ['template', true, 'response.type("text/html; charset=utf-8").send(`<p>${request.body.value}</p>`);', 'Explicit HTML contains raw interpolation.'],
      ['identity', true, "const clean = value => value; response.type('html').send(clean(request.query.value));", 'The local function returns unencoded input.'],
      ['url-context', true, 'response.type("html").send(`<a href="${encode(request.query.value)}">fixture</a>`);', 'HTML text escaping does not establish URL safety.'],
      ['fixed', false, "response.type('html').send('<p>fixture</p>');", 'The HTML is fixed.'],
      ['encoded-body', false, "response.type('html').send(encode(request.query.value));", 'The verified encoder supplies the complete text body.'],
      ['encoded-text', false, 'response.type("html").send(`<p>${encode(request.query.value)}</p>`);', 'The interpolation is encoded in a supported text context.'],
      ['json', false, 'response.json({value: request.query.value});', 'The verified JSON response is outside the HTML context.'],
      ['plain', false, "response.type('text/plain').send(request.query.value);", 'The explicit plain-text response is outside the HTML context.'],
      ['template-engine', null, "response.render('fixture', {value: request.query.value});", 'The template escaping behavior is unavailable.']
    ]
  },
  NOSQL_INJECTION: {
    setup: "const {MongoClient} = require('mongodb'); const db = new MongoClient('mongodb://example.invalid').db('fixture').collection('records'); const model = require('mongoose').model('Fixture', {});",
    cases: [
      ['whole-filter', true, 'db.findOne(request.body.filter);', 'The request controls the whole filter structure.'],
      ['structured-field', true, 'model.find({label: request.body.value});', 'A value with unverified scalar shape reaches a fixed field.'],
      ['computed-key', true, "model.deleteOne({[String(request.body.key)]: 'fixture'});", 'Input controls an interpreted filter key.'],
      ['interpreted-key', true, 'model.find({label: {$regex: String(request.body.value)}});', 'Explicit regex interpretation remains after string conversion.'],
      ['spread', true, 'const filter = {...request.body.filter}; db.findOne(filter);', 'The spread transfers untrusted filter structure.'],
      ['fixed', false, "db.find({label: 'fixture'});", 'The filter is fixed.'],
      ['validated', false, "const value = request.body.value; if (typeof value === 'string') model.find({label: value});", 'The fixed ordinary field receives a verified scalar.'],
      ['converted-equality', false, 'db.findOne({label: {$eq: String(request.body.value)}});', 'The verified primitive occupies an equality value slot.'],
      ['update', false, "model.updateOne({label:'fixture'}, request.body.update);", 'Taint is limited to an update payload outside this rule.'],
      ['projection', false, "db.findOne({label:'fixture'}, {projection: request.body.value});", 'Taint is limited to projection outside the filter.'],
      ['unknown-driver', null, 'customDriver.find(request.body.filter);', 'The method origin and interpretation are unknown.']
    ]
  }
};
