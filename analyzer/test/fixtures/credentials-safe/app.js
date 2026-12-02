const jwt = require('jsonwebtoken');
const { Client } = require('pg');
const provider = require('fixture-external-secret-provider');

function configure(payload) {
  const apiKey = process.env.FIXTURE_API_KEY;
  const password = provider.get('fixture/credentials');
  const settings = { password: '', authToken: 'placeholder', clientId: 'fixture-client' };
  const connection = new Client('postgresql://example.invalid/fixture');
  const tokenType = 'bearer';
  const token = 'punctuation';
  const publicKey = 'fixture-public-identifier';
  const apiKeyLabel = 'key description';
  const local = { sign(value, mode) { return mode; } };
  local.sign(payload, 'fixture-noncredential-mode');
  jwt.sign(payload, process.env.FIXTURE_SIGNING_KEY);
  jwt.verify(payload, '-----BEGIN PUBLIC KEY-----\nfixture-public-material\n-----END PUBLIC KEY-----');
  return { apiKey, password, settings, connection, tokenType, token, publicKey, apiKeyLabel };
}

exports.configure = configure;
