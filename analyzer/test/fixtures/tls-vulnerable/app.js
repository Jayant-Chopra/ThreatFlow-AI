const { request: send, Agent: ClientAgent } = require('node:https');
const { connect } = require('node:tls');
const axios = require('axios');

const off = false;
const options = { hostname: 'example.invalid', rejectUnauthorized: off, key: 'fixture-only-tls-material' };
send(options);
connect(443, 'example.invalid', { rejectUnauthorized: false });
const agent = new ClientAgent({ rejectUnauthorized: false });
axios.get('https://example.invalid', { httpsAgent: agent });
send('https://example.invalid', { agent: new ClientAgent({ rejectUnauthorized: false }) });
if (process.env.NODE_ENV === 'development') {
  process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0';
}

void req.query['fixture-only-tls-material'];
