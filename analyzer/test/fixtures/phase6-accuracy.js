// Fixed labels for the named rule, reviewed against the operations in each snippet.
const groups = {
  PROTOTYPE_POLLUTION: {
    setup: '', cases: [
      ['explicit-target', true, "Object.prototype[request.body.key] = 'fixture';", 'The request selects a key on the shared prototype.'],
      ['target-alias', true, "const target = Object.prototype; const key = request.body.key; target[key] = 'fixture';", 'A constant target alias still references the shared prototype.'],
      ['helper-key', true, "function record(key) { Object.prototype[key] = 'fixture'; } record(request.body.key);", 'A direct helper receives the request key.'],
      ['computed-merge', true, "Object.assign(Object.prototype, { [request.body.key]: 'fixture' });", 'The source literal chooses a key for a verified merge into the shared target.'],
      ['second-merge-field', true, "const key = request.body.key; Object.assign(Object.prototype, { fixed: 'fixture', [key]: 1 });", 'The fixed field leaves the independent computed key uncontrolled.'],
      ['null-prototype', false, "const record = Object.create(null); record[request.body.key] = 'fixture';", 'The write targets an isolated null-prototype object.'],
      ['fixed-key', false, 'Object.prototype.fixture = request.body.value;', 'A tainted value does not control which property is written in this fixed-key case.'],
      ['fixed-branch', false, "const key = request.body.key; if (key === 'fixture') Object.prototype[key] = 1;", 'The branch fixes the property name for this key-control rule.'],
      ['local-merge', false, 'const local = { assign(target, value) { return value; } }; local.assign(Object.prototype, { [request.body.key]: 1 });', 'The local lookalike does not write to the target.'],
      ['shadowed-object', false, 'function update(Object, key) { Object.prototype[key] = 1; } update({ prototype: Object.create(null) }, request.body.key);', 'The local Object parameter refers to an isolated fixture record.'],
      ['opaque-target', null, 'externalTarget()[request.body.key] = 1;', 'The target identity and prototype are unresolved.']
    ]
  },
  REDOS: {
    setup: '', cases: [
      ['literal', true, '/^(b+)+$/.test(request.body.text);', 'Overlapping repetition receives unbounded request text.'],
      ['constructor', true, "const pattern = '^(c|cc)+$'; new RegExp(pattern).exec(request.body.text);", 'Repeated overlapping alternatives receive request text through exec.'],
      ['receiver-alias', true, 'const pattern = /^(d+)+$/; const text = request.body.text; pattern.test(text);', 'Both evaluation receiver and input are statically traceable.'],
      ['helper-input', true, 'function run(text) { return /^(e+)+$/.test(text); } run(request.body.text);', 'The request text reaches a direct helper evaluation.'],
      ['nonprotective-length', true, "const text = request.body.text; if (typeof text === 'string' && text.length <= 8) response.status(200); /^(f+)+$/.test(text);", 'The evaluation occurs outside the checked branch.'],
      ['disjoint-alternatives', false, '/^(b|c)+$/.test(request.body.text);', 'The single-character alternatives are disjoint.'],
      ['fixed-text', false, "/^(b+)+$/.exec('fixture');", 'The evaluated text is a fixed bounded literal.'],
      ['protected-evaluation', false, "const text = request.body.text; if (typeof text === 'string' && text.length <= 8) /^(b+)+$/.test(text);", 'The same binding is type- and length-checked at evaluation.'],
      ['construction-only', false, "new RegExp('^(c+)+$');", 'Construction does not evaluate request input.'],
      ['shadowed-constructor', false, "const RegExp = () => ({ test() { return false; } }); RegExp('^(c+)+$').test(request.body.text);", 'The local lookalike does not evaluate a regex.'],
      ['opaque-pattern', null, 'new RegExp(configuredPattern()).test(request.body.text);', 'The pattern and its structural properties are unresolved.']
    ]
  },
  MASS_ASSIGNMENT: {
    setup: "const Record = require('mongoose').model('FixtureRecord', {});", cases: [
      ['whole-create', true, 'Record.create(request.body);', 'The body can select fields in a verified create payload.'],
      ['aliased-update', true, 'const changes = request.body.changes; Record.updateOne({ label: 1 }, changes);', 'A whole nested body object can select update fields.'],
      ['helper-spread', true, "function project(data) { return { ...data, label: 'fixture' }; } Record.updateOne({}, { $set: project(request.body) });", 'The helper preserves unrestricted field selection through spread.'],
      ['computed-field', true, "Record.findOneAndUpdate({}, { [request.body.field]: 'fixture' });", 'The body controls the update field name.'],
      ['separate-filter', true, 'Record.updateOne(request.body.filter, { $setOnInsert: request.body.changes });', 'The insertion field map is uncontrolled independently of the filter.'],
      ['fixed-field', false, 'Record.create({ label: request.body.label });', 'Only a named field value is controlled.'],
      ['fixed-projection', false, 'const { label } = request.body; Record.updateOne({}, { $set: { label } });', 'A destructured value is placed into a fixed field map.'],
      ['finite-fields', false, "const field = request.body.field === 'label' ? 'label' : 'note'; Record.updateOne({}, { [field]: request.body.value });", 'Both field names come from an explicit finite selection.'],
      ['options-only', false, "Record.updateOne({}, { label: 'fixture' }, request.body.options);", 'The body is in the options rather than the payload.'],
      ['unrelated-create', false, 'const local = { create(value) { return value; } }; local.create(request.body);', 'The local lookalike performs no record write.'],
      ['opaque-pipeline', null, 'Record.updateOne({}, configuredPipeline(request.body));', 'Pipeline construction and allowed fields are unresolved.']
    ]
  },
  UNSAFE_DESERIALIZATION: {
    setup: "const yaml = require('js-yaml'); const { all } = require('js-yaml-js-types');", cases: [
      ['direct-load', true, 'yaml.load(request.body.document, { schema: yaml.DEFAULT_SCHEMA.extend(all) });', 'The explicit function-capable schema receives request data.'],
      ['loader-alias', true, 'const { load: read } = yaml; read(request.body.document, { schema: yaml.DEFAULT_SCHEMA.extend(all) });', 'The aliased loader retains package provenance.'],
      ['options-alias', true, 'const options = { schema: yaml.DEFAULT_SCHEMA.extend(all) }; yaml.load(request.body.document, options);', 'An unchanged options alias selects reconstruction.'],
      ['schema-alias', true, 'const schema = yaml.DEFAULT_SCHEMA.extend(all); const text = request.body.document; yaml.load(text, { schema });', 'Both input and schema are resolved through lexical bindings.'],
      ['helper-input', true, 'function read(text) { return yaml.load(text, { schema: yaml.DEFAULT_SCHEMA.extend(all) }); } read(request.body.document);', 'The helper receives request data at the serialized-input role.'],
      ['json-parse', false, 'JSON.parse(request.body.document);', 'Ordinary JSON parsing has no modeled function-capable schema.'],
      ['restricted-yaml', false, 'yaml.load(request.body.document, { schema: yaml.JSON_SCHEMA });', 'The explicit schema excludes the modeled function extension.'],
      ['fixed-input', false, "yaml.load('label: fixture', { schema: yaml.DEFAULT_SCHEMA.extend(all) });", 'No untrusted serialized data reaches the loader.'],
      ['local-loader', false, 'const local = { load(value) { return value; } }; local.load(request.body.document, { schema: yaml.DEFAULT_SCHEMA.extend(all) });', 'The caller is a local passthrough.'],
      ['shadowed-yaml', false, 'function read(yaml, input) { return yaml.load(input); } read({ load(value) { return value; } }, request.body.document);', 'The receiver shadows the package and uses a local data passthrough.'],
      ['unknown-schema', null, 'yaml.load(request.body.document, configuredOptions());', 'Opaque configuration does not establish reconstruction semantics.']
    ]
  },
  UNRESTRICTED_FILE_UPLOAD: {
    setup: "const multer = require('multer');", routeBody: false, cases: [
      ['default-disk', true, "app.post('/fixture', multer({ dest: 'fixture' }).single('doc'), done);", 'Default acceptance precedes downstream handlers in proven disk storage.'],
      ['any-disk', true, "app.post('/fixture', multer({ dest: 'fixture' }).any(), done);", 'A proven disk-backed any registration has no type gate.'],
      ['disk-storage', true, "const storage = multer.diskStorage({ destination: 'fixture' }); app.post('/fixture', multer({ storage }).array('doc', 2), done);", 'A verified disk engine is installed with default acceptance despite the count cap.'],
      ['accept-callback', true, "const filter = (_r, _f, done) => done(null, true); app.post('/fixture', multer({ dest: 'fixture', fileFilter: filter }).single('doc'), done);", 'The callback directly accepts every file.'],
      ['bounded-disk', true, "const options = { dest: 'fixture', limits: { files: 1, fileSize: 128 } }; const files = multer(options).single('doc'); app.post('/fixture', files, done);", 'Size and count limits leave file type unrestricted.'],
      ['reject-callback', false, "app.post('/fixture', multer({ dest: 'fixture', fileFilter: (_r, _f, cb) => cb(null, false) }).any(), done);", 'The callback declines every file.'],
      ['zero-count', false, "app.post('/fixture', multer({ dest: 'fixture', limits: { files: 0 } }).any(), done);", 'The configured count excludes all file acceptance.'],
      ['memory-no-write', false, "app.post('/fixture', multer({ storage: multer.memoryStorage() }).single('doc'), done);", 'The fixture handler only replies and no disk persistence is present.'],
      ['unregistered', false, "multer({ dest: 'fixture' }).single('doc');", 'The middleware is constructed but never registered.'],
      ['local-lookalike', false, "const local = () => ({ single() { return done; } }); app.post('/fixture', local({ dest: 'fixture' }).single('doc'), done);", 'The registered middleware is a local handler, not Multer.'],
      ['opaque-filter', null, "app.post('/fixture', multer({ dest: 'fixture', fileFilter: externalFilter }).single('doc'), done);", 'The callback may permit or reject files and has no visible implementation.']
    ]
  }
};

// Selected separately from the development fixtures by the same development process.
const holdout = {
  PROTOTYPE_POLLUTION: [['block-alias', true, "if (request.body.enabled) { const shared = Object.prototype; shared[request.body.key] = 1; }", 'A conditional branch retains the shared target and an uncontrolled key.']],
  REDOS: [['unrelated-bound', true, "const input = request.body.text; const other = request.body.label; if (typeof other === 'string' && other.length <= 8) /^(v+)+$/.test(input);", 'The guard limits a different binding.']],
  MASS_ASSIGNMENT: [['spread-fixed-shape', false, 'const fixed = { label: request.body.label }; Record.create({ ...fixed, note: request.body.note });', 'The spread originates from a verified fixed shape.']],
  UNSAFE_DESERIALIZATION: [['data-only-alias', false, 'const { load: read, JSON_SCHEMA: schema } = yaml; read(request.body.document, { schema });', 'A named restrictive schema remains data-only through its alias.']],
  UNRESTRICTED_FILE_UPLOAD: [['separate-route-alias', true, "const build = multer({ dest: 'fixture' }); const middleware = build.single('doc'); app.put('/replacement', middleware, done);", 'A PUT route installs a verified aliased disk-backed middleware.']]
};

module.exports = { groups, holdout };
