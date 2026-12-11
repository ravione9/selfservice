const crypto = require('crypto');
const fs = require('fs').promises;
const path = require('path');

const TLS_DIR = process.env.NGINX_TLS_DIR || path.join(__dirname, '..', 'nginx-tls');
const FULLCHAIN = 'fullchain.pem';
const PRIVKEY = 'privkey.pem';

function validateFullchainPem(pem) {
  const s = String(pem).trim();
  if (!/-----BEGIN CERTIFICATE-----/.test(s)) throw new Error('HTTPS certificate must be PEM (BEGIN CERTIFICATE).');
  if (s.length > 20000) throw new Error('HTTPS certificate PEM is too large.');
  return s;
}

function validatePrivkeyPem(pem) {
  const s = String(pem).trim();
  if (!/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/.test(s)) throw new Error('HTTPS private key must be PEM (BEGIN PRIVATE KEY).');
  if (s.length > 20000) throw new Error('HTTPS private key PEM is too large.');
  return s;
}

function certMeta(fullchainPem) {
  const block = String(fullchainPem).match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
  if (!block) return null;
  try {
    const cert = new crypto.X509Certificate(block[0]);
    return { subject: cert.subject, validFrom: cert.validFrom, validTo: cert.validTo };
  } catch {
    return null;
  }
}

function pemFingerprint(pem) {
  if (!pem || !String(pem).trim()) return null;
  return crypto.createHash('sha256').update(String(pem).trim()).digest('hex').slice(0, 16);
}

async function readDiskPems() {
  try {
    const [fullchain, privkey] = await Promise.all([
      fs.readFile(path.join(TLS_DIR, FULLCHAIN), 'utf8'),
      fs.readFile(path.join(TLS_DIR, PRIVKEY), 'utf8'),
    ]);
    return { fullchain, privkey };
  } catch {
    return null;
  }
}

async function filesOnDisk() {
  const pems = await readDiskPems();
  if (!pems) return { fullchain: false, privkey: false };
  return { fullchain: !!pems.fullchain.trim(), privkey: !!pems.privkey.trim() };
}

/** Write fullchain + key to the directory nginx mounts (requires writable volume). */
async function writeTlsFiles(fullchainPem, privkeyPem) {
  const fullchain = validateFullchainPem(fullchainPem);
  const privkey = validatePrivkeyPem(privkeyPem);
  try {
    await fs.mkdir(TLS_DIR, { recursive: true });
    await fs.writeFile(path.join(TLS_DIR, FULLCHAIN), fullchain + '\n', { mode: 0o644 });
    await fs.writeFile(path.join(TLS_DIR, PRIVKEY), privkey + '\n', { mode: 0o600 });
  } catch (e) {
    if (e.code === 'EACCES') {
      throw new Error(
        'Permission denied writing TLS files. On the server run: chown -R 1000:1000 nginx/tls && docker-compose restart sspr',
      );
    }
    throw e;
  }
  return { meta: certMeta(fullchain) };
}

async function applyFromConfig(config) {
  const fullchain = config.tls?.fullchainPem;
  const privkey = config.tls?.privkeyPem;
  if (!fullchain || !privkey) {
    return { applied: false, reason: 'Paste both certificate and private key, save settings, then apply.' };
  }
  const { meta } = await writeTlsFiles(fullchain, privkey);
  return { applied: true, meta };
}

async function status(config) {
  const stored = !!(config.tls?.fullchainPem && config.tls?.privkeyPem);
  const disk = await filesOnDisk();
  const meta = stored ? certMeta(config.tls.fullchainPem) : null;
  const diskPems = await readDiskPems();
  const diskMeta = diskPems?.fullchain ? certMeta(diskPems.fullchain) : null;
  const storedFp = stored ? pemFingerprint(config.tls.fullchainPem) : null;
  const diskFp = diskPems?.fullchain ? pemFingerprint(diskPems.fullchain) : null;
  const filesMatchStored = !!(storedFp && diskFp && storedFp === diskFp);
  return {
    stored,
    disk,
    meta,
    diskMeta,
    storedFp,
    diskFp,
    filesMatchStored,
    tlsDir: TLS_DIR,
    reloadNginxHint: 'nginx only loads new certificates after reload — on the server run: docker-compose restart nginx',
  };
}

module.exports = {
  applyFromConfig,
  status,
  validateFullchainPem,
  validatePrivkeyPem,
  TLS_DIR,
};