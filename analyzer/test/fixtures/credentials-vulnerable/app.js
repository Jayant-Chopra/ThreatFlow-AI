const { sign: issue } = require('jsonwebtoken');
const { Client } = require('pg');

function configure(payload) {
  const apiKey = 'fixture-nonfunctional-credential-01'; const authToken = 'fixture-nonfunctional-credential-02';
  const settings = { password: 'fixture-nonfunctional-credential-03' };
  const client = new Client('postgresql://fixture:fixture-nonfunctional-credential-04@example.invalid/fixture');
  const clientSecret = process.env.FIXTURE_SECRET ?? 'fixture-nonfunctional-credential-05';
  issue(payload, 'fixture-nonfunctional-credential-06');
  const signingMaterial = 'fixture-nonfunctional-credential-07';
  issue(payload, signingMaterial);
  return { apiKey, authToken, settings, client, clientSecret };
}

exports.configure = configure;
