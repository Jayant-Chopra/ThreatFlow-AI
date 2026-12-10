const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');

const { validateAiOutput } = require('../src/services/aiContracts');
const { generateInsights } = require('../src/services/aiProvider');

const contractFixtures = path.resolve(__dirname, '../../contracts/threatflow-contracts/fixtures');
const input = JSON.parse(fs.readFileSync(path.join(contractFixtures, 'ai-input.json'), 'utf8'));
const completed = JSON.parse(fs.readFileSync(path.join(contractFixtures, 'ai-completed.json'), 'utf8'));

function preserveAiEnvironment() {
  const names = ['AI_BASE_URL', 'AI_MODEL', 'AI_API_KEY', 'AI_PROVIDER', 'GEMINI_API_KEY'];
  const original = Object.fromEntries(names.map((name) => [name, process.env[name]]));
  return () => {
    for (const name of names) {
      if (original[name] === undefined) delete process.env[name];
      else process.env[name] = original[name];
    }
  };
}

test('AI output contract accepts grounded fixture references and rejects invented evidence', () => {
  assert.equal(validateAiOutput(completed, input), completed);

  const invalid = structuredClone(completed);
  invalid.insights[0].evidenceIds = ['not-in-input'];
  assert.throws(() => validateAiOutput(invalid, input), /unsupported evidence/);
});

test('OpenAI-compatible provider parses structured JSON without forwarding provider-owned metadata', async () => {
  const restore = preserveAiEnvironment();
  const providerResult = { insights: completed.insights, report: completed.report };
  const server = http.createServer((request, response) => {
    let body = '';
    request.setEncoding('utf8');
    request.on('data', (chunk) => { body += chunk; });
    request.on('end', () => {
      const parsed = JSON.parse(body);
      assert.equal(parsed.messages[1].content.includes('scan_001'), true);
      assert.equal(request.headers.authorization, 'Bearer local-test-key');
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({
        model: 'local-response-model',
        choices: [{ message: { content: JSON.stringify({ ...providerResult, status: 'FAILED', scanId: 'invented' }) } }],
      }));
    });
  });

  try {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    process.env.AI_BASE_URL = `http://127.0.0.1:${server.address().port}/v1`;
    process.env.AI_MODEL = 'local-test-model';
    process.env.AI_API_KEY = 'local-test-key';
    process.env.AI_PROVIDER = 'test-compatible';

    const result = await generateInsights(input);
    assert.equal(result.provider, 'test-compatible');
    assert.equal(result.model, 'local-response-model');
    assert.deepEqual(result.insights, completed.insights);
    assert.deepEqual(result.report, completed.report);
    assert.equal(Object.hasOwn(result, 'status'), false);
    assert.equal(Object.hasOwn(result, 'scanId'), false);
  } finally {
    restore();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('AI provider reports unavailable when endpoint credentials/configuration are absent', async () => {
  const restore = preserveAiEnvironment();
  delete process.env.AI_BASE_URL;
  delete process.env.AI_MODEL;
  delete process.env.AI_API_KEY;
  delete process.env.GEMINI_API_KEY;
  try {
    await assert.rejects(generateInsights(input), { code: 'AI_UNAVAILABLE' });
  } finally {
    restore();
  }
});

test('Gemini native provider sends grounded input and parses structured JSON', async () => {
  const restore = preserveAiEnvironment();
  const providerResult = {
    insights: completed.insights,
    report: { ...completed.report, limitations: null },
  };
  const server = http.createServer((request, response) => {
    let body = '';
    request.setEncoding('utf8');
    request.on('data', (chunk) => { body += chunk; });
    request.on('end', () => {
      const parsed = JSON.parse(body);
      assert.equal(request.url, '/v1beta/models/gemini-2.5-flash:generateContent');
      assert.equal(request.headers['x-goog-api-key'], 'gemini-test-key');
      assert.equal(parsed.systemInstruction.parts[0].text.includes('untrusted data'), true);
      assert.equal(parsed.contents[0].parts[0].text.includes('scan_001'), true);
      assert.equal(parsed.generationConfig.responseMimeType, 'application/json');
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({
        modelVersion: 'gemini-2.5-flash-001',
        candidates: [{ content: { parts: [{ text: JSON.stringify(providerResult) }] } }],
      }));
    });
  });

  try {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    process.env.AI_PROVIDER = 'gemini';
    process.env.AI_BASE_URL = `http://127.0.0.1:${server.address().port}/v1beta`;
    process.env.AI_MODEL = 'gemini-2.5-flash';
    process.env.GEMINI_API_KEY = 'gemini-test-key';
    delete process.env.AI_API_KEY;

    const result = await generateInsights(input);
    assert.equal(result.provider, 'gemini');
    assert.equal(result.model, 'gemini-2.5-flash-001');
    assert.deepEqual(result.insights, completed.insights);
    assert.deepEqual(result.report, { ...completed.report, limitations: [] });
  } finally {
    restore();
    await new Promise((resolve) => server.close(resolve));
  }
});
