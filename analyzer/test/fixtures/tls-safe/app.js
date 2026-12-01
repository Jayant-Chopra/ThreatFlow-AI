const https = require('node:https');
const tls = require('node:tls');
const http = require('node:http');
const axios = require('axios');

https.request('https://example.invalid', { rejectUnauthorized: true });
https.get({ hostname: 'example.invalid' });
tls.connect({ host: 'example.invalid', ca: 'fixture-only-ca-material' });
tls.connect({ host: 'example.invalid', rejectUnauthorized: process.env.FIXTURE_VERIFY === 'yes' });
tls.connect({ host: 'example.invalid', checkServerIdentity: customIdentity });
const secure = new https.Agent({ rejectUnauthorized: true });
axios.request({ url: 'https://example.invalid', httpsAgent: secure });
tls.createServer({ rejectUnauthorized: false });
https.createServer({ rejectUnauthorized: false });
http.request({ hostname: 'example.invalid', rejectUnauthorized: false });
const unrelated = { request(value) { return value; } };
unrelated.request({ rejectUnauthorized: false });
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';
process.env.NODE_TLS_REJECT_UNAUTHORIZED = process.env.FIXTURE_VERIFY;
{
  const process = { env: {} };
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
}

void req.query['fixture-only-ca-material'];
