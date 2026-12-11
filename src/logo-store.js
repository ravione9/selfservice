const crypto = require('crypto');
const fs = require('fs').promises;
const path = require('path');

const DEFAULT_LOGO = '/logo.svg';
const BRAND_DIR = process.env.BRANDING_DIR || path.join(__dirname, '..', 'public', 'branding');
const LOGO_NAME = 'custom-logo';
const MAX_BYTES = 512 * 1024;

const MIME_EXT = {
  'image/svg+xml': 'svg',
  'image/png': 'png',
  'image/jpeg': 'jpg',
  'image/webp': 'webp',
  'image/gif': 'gif',
};

function mimeFromBuffer(buf, name = '') {
  if (buf[0] === 0x89 && buf[1] === 0x50) return 'image/png';
  if (buf[0] === 0xff && buf[1] === 0xd8) return 'image/jpeg';
  if (buf[0] === 0x47 && buf[1] === 0x49) return 'image/gif';
  if (buf.slice(0, 4).toString() === 'RIFF' && buf.slice(8, 12).toString() === 'WEBP') return 'image/webp';
  const text = buf.slice(0, 200).toString('utf8').trim();
  if (text.startsWith('<svg') || (text.includes('<svg') && name.toLowerCase().endsWith('.svg'))) return 'image/svg+xml';
  return null;
}

function validateLogoBuffer(buf, mime) {
  if (!buf || !buf.length) throw new Error('Logo file is empty.');
  if (buf.length > MAX_BYTES) throw new Error('Logo must be 512 KB or smaller.');
  if (!MIME_EXT[mime]) throw new Error('Logo must be SVG, PNG, JPEG, WebP, or GIF.');
  if (mime === 'image/svg+xml') {
    const text = buf.toString('utf8');
    if (/<script/i.test(text)) throw new Error('SVG logo cannot contain script tags.');
  }
}

function bufferFromConfig(config) {
  const b64 = config?.branding?.logoData;
  const mime = config?.branding?.logoMime;
  if (!b64 || !mime) return null;
  try {
    const buf = Buffer.from(b64, 'base64');
    if (!buf.length) return null;
    return { buf, mime };
  } catch {
    return null;
  }
}

async function findCustomOnDisk() {
  for (const [mime, ext] of Object.entries(MIME_EXT)) {
    const p = path.join(BRAND_DIR, `${LOGO_NAME}.${ext}`);
    try {
      const buf = await fs.readFile(p);
      return { path: p, mime, buf };
    } catch { /* try next */ }
  }
  return null;
}

async function resolveCustomLogo(config) {
  const disk = await findCustomOnDisk();
  if (disk) return disk;
  const fromDb = bufferFromConfig(config);
  if (fromDb) return fromDb;
  return null;
}

async function writeCustomLogo(buf, mime) {
  validateLogoBuffer(buf, mime);
  const ext = MIME_EXT[mime];
  try {
    await fs.mkdir(BRAND_DIR, { recursive: true });
    const filePath = path.join(BRAND_DIR, `${LOGO_NAME}.${ext}`);
    for (const e of Object.values(MIME_EXT)) {
      try { await fs.unlink(path.join(BRAND_DIR, `${LOGO_NAME}.${e}`)); } catch { /* ignore */ }
    }
    await fs.writeFile(filePath, buf);
    return { filePath, mime, size: buf.length, diskWritten: true };
  } catch (e) {
    if (e.code === 'EROFS' || e.code === 'EACCES' || e.code === 'EPERM') {
      return { mime, size: buf.length, diskWritten: false };
    }
    throw new Error(`Could not write logo file: ${e.message}`);
  }
}

async function clearCustomLogo() {
  for (const e of Object.values(MIME_EXT)) {
    try { await fs.unlink(path.join(BRAND_DIR, `${LOGO_NAME}.${e}`)); } catch { /* ignore */ }
  }
}

function fingerprint(buf) {
  if (!buf) return '0';
  return crypto.createHash('sha256').update(buf).digest('hex').slice(0, 12);
}

async function applyFromConfig(config) {
  const fromDb = bufferFromConfig(config);
  if (!fromDb) {
    return { applied: false, reason: 'No custom logo saved.' };
  }
  const written = await writeCustomLogo(fromDb.buf, fromDb.mime);
  return { applied: true, diskWritten: written.diskWritten, ...written };
}

async function status(config) {
  const disk = await findCustomOnDisk();
  const fromDb = bufferFromConfig(config);
  const stored = !!fromDb;
  return {
    stored,
    onDisk: !!disk,
    mime: disk?.mime || fromDb?.mime || null,
    size: disk?.buf?.length || fromDb?.buf?.length || 0,
    logoUrl: config.branding?.logoUrl || '',
  };
}

async function publicLogoUrl(config) {
  const external = String(config.branding?.logoUrl || '').trim();
  if (external) {
    if (!/^https?:\/\/[^\s]+$/i.test(external)) return DEFAULT_LOGO;
    return external;
  }
  const custom = await resolveCustomLogo(config);
  if (custom) return `/branding/logo?v=${fingerprint(custom.buf)}`;
  return DEFAULT_LOGO;
}

function serveLogo(getConfig) {
  return async (_req, res) => {
    const config = typeof getConfig === 'function' ? getConfig() : getConfig;
    const custom = await resolveCustomLogo(config);
    if (!custom) return res.redirect(302, DEFAULT_LOGO);
    res.set('Cache-Control', 'public, max-age=300');
    res.type(custom.mime);
    return res.send(custom.buf);
  };
}

module.exports = {
  applyFromConfig,
  clearCustomLogo,
  findCustomOnDisk,
  publicLogoUrl,
  serveLogo,
  status,
  writeCustomLogo,
  MIME_EXT,
  mimeFromBuffer,
  bufferFromConfig,
};