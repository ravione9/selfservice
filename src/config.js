const crypto = require('crypto');
const { pool } = require('./db');
const { encrypt, decrypt } = require('./crypto-util');

// Only bootstrap values come from the environment. Everything else lives in MySQL and is edited in the admin GUI.
const config = {
  port: parseInt(process.env.PORT || '3000', 10),
  trustProxy: process.env.TRUST_PROXY === 'true',
  appSecret: process.env.APP_SECRET,
  ad: {}, otp: {}, sms: {}, tls: {}, branding: {},
  passwordMinLength: 12,
};

// Field catalogue: drives defaults, validation, storage and the admin form.
const FIELDS = [
  // Branding
  { path: 'branding.logoUrl', group: 'Branding', label: 'Logo URL (optional)', type: 'string', def: '', ph: 'https://cdn.example.com/logo.svg', help: 'If set, used instead of an uploaded file. Leave empty to use upload or default logo.svg.' },
  { path: 'branding.logoMime', group: 'Branding', label: 'Logo MIME', type: 'string', def: '', hidden: true },
  { path: 'branding.logoData', group: 'Branding', label: 'Logo data', type: 'string', secret: true, def: '', hidden: true },
  // Active Directory
  { path: 'ad.url', group: 'Active Directory', label: 'LDAPS server URL', type: 'string', def: '', ph: 'ldaps://dc01.corp.example.com:636', help: 'Must start with ldaps:// (AD only allows password changes over TLS).' },
  { path: 'ad.baseDn', group: 'Active Directory', label: 'Base DN', type: 'string', def: '', ph: 'DC=corp,DC=example,DC=com' },
  { path: 'ad.bindDn', group: 'Active Directory', label: 'Service account DN', type: 'string', def: '', ph: 'CN=svc-sspr,OU=Service Accounts,DC=corp,DC=example,DC=com', help: 'Delegate Reset Password, Unlock account (write lockoutTime), and read rights. Do not use a Domain Admin.' },
  { path: 'ad.bindPassword', group: 'Active Directory', label: 'Service account password', type: 'password', secret: true, def: '' },
  { path: 'ad.caPem', group: 'Active Directory', label: 'DC or CA certificate (PEM, optional)', type: 'textarea', def: '', help: 'For strict trust: paste the DC LDAPS certificate and/or issuing CA (full PEM blocks). Leave empty only if using trust-self-signed below.' },
  { path: 'ad.tlsTrust', group: 'Active Directory', label: 'LDAPS certificate trust', type: 'select', options: ['strict', 'trust-self-signed'], def: 'trust-self-signed', help: 'trust-self-signed = accept the DC’s self-signed cert (typical for internal lab/testing). strict = verify using the PEM above or the container OS trust store.' },
  { path: 'ad.mobileAttr', group: 'Active Directory', label: 'Mobile number attribute', type: 'string', def: 'mobile' },
  { path: 'ad.blockedDnParts', group: 'Active Directory', label: 'Blocked DN parts (comma separated)', type: 'string', def: 'OU=Admins,CN=Domain Admins', help: 'Users whose DN contains any of these cannot self-reset.' },
  { path: 'ad.allowPrivileged', group: 'Active Directory', label: 'Allow privileged AD accounts', type: 'select', options: ['no', 'yes'], def: 'no', help: 'Default no: accounts with adminCount=1 cannot reset (audit shows otp_request_rejected / privileged). Set yes only for lab testing with admin accounts.' },
  { path: 'ad.unlockOnReset', group: 'Active Directory', label: 'Unlock account on password reset', type: 'select', options: ['yes', 'no'], def: 'yes', help: 'Default yes: clears AD lockout (lockoutTime) as part of reset, before setting the new password.' },
  // OTP
  { path: 'otp.length', group: 'OTP', label: 'OTP length (digits)', type: 'int', min: 4, max: 8, def: 6 },
  { path: 'otp.ttl', group: 'OTP', label: 'OTP validity (seconds)', type: 'int', min: 300, max: 300, def: 300, help: 'Fixed at 5 minutes for all OTPs.' },
  { path: 'otp.maxAttempts', group: 'OTP', label: 'Max verify attempts', type: 'int', min: 1, max: 10, def: 3 },
  { path: 'otp.cooldown', group: 'OTP', label: 'Resend cooldown (seconds)', type: 'int', min: 0, max: 600, def: 60 },
  { path: 'otp.resetTokenTtl', group: 'OTP', label: 'Reset window after OTP (seconds)', type: 'int', min: 60, max: 1800, def: 300 },
  // SMS
  { path: 'sms.provider', group: 'SMS (OTP delivery)', label: 'SMS provider', type: 'select', options: ['console', 'twilio', 'http', 'bridge'], def: 'console', help: 'console = log only (testing). bridge = Lenskart Bridge Communication Service (OTP API).' },
  { path: 'sms.defaultCountryCode', group: 'SMS (OTP delivery)', label: 'Default country code', type: 'string', def: '+91' },
  { path: 'sms.bridgeAuthUrl', group: 'SMS (OTP delivery)', label: 'Bridge auth URL', type: 'string', def: 'https://bridge-communication-service-intnl.preprod.lenskart.com/api/v1/create-auth-token', ph: 'https://bridge-communication-service-intnl.preprod.lenskart.com/api/v1/create-auth-token', help: 'Testing: use preprod. GET with header seed_token; returns a JWT for the send API.' },
  { path: 'sms.bridgeSendUrl', group: 'SMS (OTP delivery)', label: 'Bridge send URL', type: 'string', def: 'https://bridge-communication-service-intnl.preprod.lenskart.com/api/v4/communication-api/6cdaeb88cda6a45a68beccab/IN/en', ph: 'https://bridge-communication-service-intnl.preprod.lenskart.com/api/v4/communication-api/…/IN/en', help: 'Testing: use preprod (same host as auth). POST { payload: { mobile, otp, communication_type } } with header token.' },
  { path: 'sms.bridgeSeedToken', group: 'SMS (OTP delivery)', label: 'Bridge seed token', type: 'password', secret: true, def: '' },
  { path: 'sms.twilioSid', group: 'SMS (OTP delivery)', label: 'Twilio Account SID', type: 'string', def: '' },
  { path: 'sms.twilioToken', group: 'SMS (OTP delivery)', label: 'Twilio Auth Token', type: 'password', secret: true, def: '' },
  { path: 'sms.twilioFrom', group: 'SMS (OTP delivery)', label: 'Twilio From number', type: 'string', def: '' },
  { path: 'sms.httpUrl', group: 'SMS (OTP delivery)', label: 'HTTP gateway URL', type: 'string', def: '', help: 'POST JSON {to, message} with Bearer token.' },
  { path: 'sms.httpToken', group: 'SMS (OTP delivery)', label: 'HTTP gateway token', type: 'password', secret: true, def: '' },
  // HTTPS (nginx)
  { path: 'tls.fullchainPem', group: 'HTTPS (nginx)', label: 'TLS certificate (fullchain PEM)', type: 'textarea', secret: true, def: '', help: 'Paste the server cert + intermediate CAs (fullchain.pem). Saved encrypted in MySQL; written to nginx/tls on save/apply.' },
  { path: 'tls.privkeyPem', group: 'HTTPS (nginx)', label: 'TLS private key (PEM)', type: 'textarea', secret: true, def: '', help: 'Paste privkey.pem, click Save settings, then Apply HTTPS. Always run docker-compose restart nginx on the server afterward.' },
  // Policy
  { path: 'passwordMinLength', group: 'Password policy', label: 'Minimum password length', type: 'int', min: 8, max: 64, def: 12, help: 'Users must also meet app rules: 3 of 4 character types (lower, upper, digit, symbol), no username in password. AD may enforce history and extra rules.' },
];

const FIELD_BY_PATH = Object.fromEntries(FIELDS.map(f => [f.path, f]));

function setPath(obj, path, val) {
  const parts = path.split('.');
  let o = obj;
  while (parts.length > 1) o = o[parts.shift()];
  o[parts[0]] = val;
}
function getPath(obj, path) { return path.split('.').reduce((o, k) => o && o[k], obj); }

async function readRaw() {
  const [rows] = await pool.query('SELECT `key`, value FROM settings');
  return Object.fromEntries(rows.map(r => [r.key, r.value]));
}

/** Load all settings from MySQL into the live `config` object. */
async function load() {
  const raw = await readRaw();
  for (const f of FIELDS) {
    let v = f.def;
    if (raw[f.path] !== undefined) {
      try { v = f.secret ? decrypt(raw[f.path], config.appSecret) : JSON.parse(raw[f.path]); }
      catch { v = f.def; console.error(`Could not read setting ${f.path} (wrong APP_SECRET?)`); }
    }
    setPath(config, f.path, v);
  }
  // Internal HMAC secret for OTPs: generated once, never shown in the GUI
  if (raw['internal.otpSecret']) {
    try { config.otp.secret = decrypt(raw['internal.otpSecret'], config.appSecret); } catch { raw['internal.otpSecret'] = null; }
  }
  if (!config.otp.secret) {
    config.otp.secret = crypto.randomBytes(48).toString('hex');
    await upsert('internal.otpSecret', encrypt(config.otp.secret, config.appSecret));
  }
}

const upsert = (key, value) => pool.query(
  'INSERT INTO settings (`key`, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)', [key, value]);

function validateValue(f, v) {
  if (f.type === 'int') {
    const n = Number(v);
    if (!Number.isInteger(n) || n < f.min || n > f.max) throw new Error(`${f.label}: must be a whole number ${f.min}–${f.max}`);
    return n;
  }
  v = String(v ?? '');
  if (f.type === 'select' && !f.options.includes(v)) throw new Error(`${f.label}: invalid choice`);
  if (f.path === 'ad.url' && v && !/^ldaps:\/\/[^\s]+$/i.test(v)) throw new Error('LDAPS server URL must start with ldaps://');
  if ((f.path === 'sms.httpUrl' || f.path === 'sms.bridgeAuthUrl' || f.path === 'sms.bridgeSendUrl') && v && !/^https?:\/\/[^\s]+$/i.test(v)) {
    throw new Error(`${f.label} must be http(s)://`);
  }
  if (f.path === 'branding.logoUrl' && v && !/^https?:\/\/[^\s]+$/i.test(v)) throw new Error('Logo URL must start with http:// or https://');
  if (f.path === 'ad.caPem' && v.trim() && !/-----BEGIN CERTIFICATE-----/.test(v)) throw new Error('CA certificate must be in PEM format');
  if (f.path === 'tls.fullchainPem' && v.trim() && !/-----BEGIN CERTIFICATE-----/.test(v)) throw new Error('TLS certificate must be PEM format');
  if (f.path === 'tls.privkeyPem' && v.trim() && !/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/.test(v)) throw new Error('TLS private key must be PEM format');
  if (f.path === 'branding.logoData') {
    if (typeof v !== 'string' || v.length > 900000) throw new Error('Logo file too large.');
    return v;
  }
  if (v.length > (f.type === 'textarea' ? 20000 : 500)) throw new Error(`${f.label}: too long`);
  return f.type === 'textarea' ? v.trim() : v.trim();
}

/** Save a patch {path: value}. Empty secret values mean "leave unchanged". Returns changed paths. */
async function save(patch) {
  const changed = [];
  const writes = [];
  for (const [path, v] of Object.entries(patch || {})) {
    const f = FIELD_BY_PATH[path];
    if (!f) continue;
    if (String(v) === '' && (path === 'branding.logoData' || path === 'branding.logoMime')) {
      await pool.query('DELETE FROM settings WHERE `key` = ?', [path]);
      changed.push(path);
      continue;
    }
    if (f.secret) {
      if (typeof v === 'string' && v !== '') {
        writes.push([path, encrypt(validateValue(f, v), config.appSecret)]);
        changed.push(path);
      }
      continue;
    }
    writes.push([path, JSON.stringify(validateValue(f, v))]);
    changed.push(path);
  }
  for (const [k, v] of writes) await upsert(k, v);
  await load();
  if (changed.some(p => p.startsWith('sms.bridge'))) {
    try { require('./sms').clearBridgeTokenCache(); } catch { /* sms not loaded */ }
  }
  return changed;
}

/** Values for the admin form; secrets are never sent back, only whether they are set. */
function forAdmin() {
  const values = {}, secretsSet = {};
  for (const f of FIELDS) {
    const v = getPath(config, f.path);
    if (f.secret) { values[f.path] = ''; secretsSet[f.path] = !!v; } else values[f.path] = v;
  }
  const fields = FIELDS.filter(f => !f.hidden).map(({ path, group, label, type, options, help, ph, min, max, secret, def }) =>
    ({ path, group, label, type, options, help, ph, min, max, secret: !!secret, def }));
  return { fields, values, secretsSet };
}

function isConfigured() {
  return !!(config.ad.url && config.ad.baseDn && config.ad.bindDn && config.ad.bindPassword);
}

module.exports = { config, load, save, forAdmin, isConfigured };
