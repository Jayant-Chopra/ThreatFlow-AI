const crypto = require('node:crypto');
const { createHash: digest, createCipheriv: encrypt } = require('crypto');
const obsolete = 'DES-EDE3-CBC';
const alias = obsolete;

function processFixture(password, material, iv) {
  digest('md5').update(password).digest('hex');
  const hash = crypto.createHash('sha1');
  hash.update(password);
  crypto.createHmac('md5', material); crypto.createSign('RSA-SHA1');
  encrypt(alias, 'fixture-only-crypto-material', iv);
  crypto.hash('sha1', password);
  return req.query['fixture-only-crypto-material'];
}

exports.processFixture = processFixture;
