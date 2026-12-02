const crypto = require('node:crypto');
const { createCipheriv } = require('crypto');

function processFixture(password, material, iv, content, algorithm) {
  const checksum = crypto.createHash('md5').update(content).digest('hex');
  crypto.createHash('sha256').update(password);
  crypto.createHmac('sha256', material);
  crypto.createSign('RSA-SHA256');
  createCipheriv('aes-256-gcm', material, iv);
  crypto.createHash(algorithm).update(password);
  const displayText = 'md5 and des-cbc are text in this fixture';
  const local = { createHash(value) { return value; } };
  local.createHash('md5');
  {
    const createCipheriv = (value) => value;
    createCipheriv('des-cbc');
  }
  return { checksum, displayText };
}

exports.processFixture = processFixture;
