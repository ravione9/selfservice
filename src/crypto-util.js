const crypto = require('crypto');
const { promisify } = require('util');
const scrypt = promisify(crypto.scrypt);

// ---- Password hashing (admin accounts) ----
async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, 64);
  return `${salt.toString('hex')}:${key.toString('hex')}`;
}

async function verifyPassword(password, stored) {
  const [saltHex, keyHex] = String(stored).split(':');
  if (!saltHex || !keyHex) return false;
  const expected = Buffer.from(keyHex, 'hex');
  const key = await scrypt(password, Buffer.from(saltHex, 'hex'), expected.length);
  return crypto.timingSafeEqual(key, expected);
}

// ---- Secret encryption at rest (AES-256-GCM, key derived from APP_SECRET) ----
function keyFrom(appSecret) {
  return crypto.createHash('sha256').update('sspr-settings:' + appSecret).digest();
}

function encrypt(plain, appSecret) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', keyFrom(appSecret), iv);
  const enc = Buffer.concat([c.update(String(plain), 'utf8'), c.final()]);
  return 'enc:' + Buffer.concat([iv, c.getAuthTag(), enc]).toString('base64');
}

function decrypt(blob, appSecret) {
  const raw = Buffer.from(String(blob).slice(4), 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', keyFrom(appSecret), raw.subarray(0, 12));
  d.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString('utf8');
}

module.exports = { hashPassword, verifyPassword, encrypt, decrypt };
