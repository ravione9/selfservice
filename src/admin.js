const crypto = require('crypto');
const express = require('express');
const rateLimit = require('express-rate-limit');
const { pool } = require('./db');
const settings = require('./config');
const ad = require('./ad');
const sms = require('./sms');
const { hashPassword, verifyPassword } = require('./crypto-util');
const { audit } = require('./audit');
const { auditRowsToCsv } = require('./audit-format');
const tlsStore = require('./tls-store');
const logoStore = require('./logo-store');

const router = express.Router();
// Express 4 does not catch rejected promises: forward them to the error handler.
for (const m of ['get', 'post', 'put', 'delete']) {
  const orig = router[m].bind(router);
  router[m] = (p, ...h) => orig(p, ...h.map(fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next)));
}
const COOKIE = 'sspr_admin';
const IDLE_MS = 30 * 60 * 1000;
const sessions = new Map(); // token -> {adminId, username, lastSeen}
const failures = new Map(); // username -> {count, until}
const DUMMY_HASH = '00'.repeat(16) + ':' + '00'.repeat(64);

const getCookie = (req, name) => (req.headers.cookie || '').split(';')
  .map(c => c.trim().split('=')).find(([k]) => k === name)?.[1];

function setSessionCookie(req, res, token, maxAge) {
  const secure = req.secure || req.headers['x-forwarded-proto'] === 'https';
  res.setHeader('Set-Cookie',
    `${COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/api/admin; Max-Age=${maxAge}${secure ? '; Secure' : ''}`);
}

function requireAdmin(req, res, next) {
  const token = getCookie(req, COOKIE);
  const s = token && sessions.get(token);
  if (!s || Date.now() - s.lastSeen > IDLE_MS) {
    if (token) sessions.delete(token);
    return res.status(401).json({ error: 'Not logged in.' });
  }
  s.lastSeen = Date.now();
  req.admin = s; req.token = token;
  next();
}

// State-changing requests must be JSON (forces a CORS preflight for cross-site callers) – on top of SameSite=Strict.
router.use((req, res, next) => {
  if (['POST', 'PUT', 'DELETE'].includes(req.method) && !req.is('application/json')) {
    return res.status(415).json({ error: 'JSON required.' });
  }
  next();
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, max: 20, standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many login attempts. Try again later.' },
});

const { checkPassword } = require('./password-policy');

function passwordProblem(pw, username) {
  return checkPassword(pw, { minLength: settings.config.passwordMinLength, sam: username });
}

router.post('/login', loginLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' || !username || username.length > 64) {
    return res.status(400).json({ error: 'Enter username and password.' });
  }
  const key = username.toLowerCase();
  const f = failures.get(key);
  if (f && f.until > Date.now()) {
    return res.status(429).json({ error: 'Account temporarily locked. Try again in a few minutes.' });
  }
  const [rows] = await pool.query('SELECT id, username, password_hash, must_change FROM admins WHERE username = ?', [username]);
  const a = rows[0];
  const ok = await verifyPassword(password, a ? a.password_hash : DUMMY_HASH).catch(() => false);
  if (!a || !ok) {
    const n = (f?.count || 0) + 1;
    failures.set(key, { count: n, until: n >= 5 ? Date.now() + 15 * 60 * 1000 : 0 });
    audit('admin_login_failed', { username, ip: req.ip });
    return res.status(401).json({ error: 'Invalid username or password.' });
  }
  failures.delete(key);
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { adminId: a.id, username: a.username, lastSeen: Date.now() });
  setSessionCookie(req, res, token, IDLE_MS / 1000);
  audit('admin_login', { username: a.username, ip: req.ip });
  res.json({ username: a.username, mustChange: !!a.must_change });
});

router.post('/logout', requireAdmin, (req, res) => {
  sessions.delete(req.token);
  setSessionCookie(req, res, '', 0);
  res.json({ ok: true });
});

router.get('/me', requireAdmin, async (req, res) => {
  const [rows] = await pool.query('SELECT must_change FROM admins WHERE id = ?', [req.admin.adminId]);
  res.json({ username: req.admin.username, mustChange: !!rows[0]?.must_change });
});

router.get('/settings', requireAdmin, async (_req, res) => {
  res.json({
    ...settings.forAdmin(),
    tlsStatus: await tlsStore.status(settings.config),
    brandingStatus: await logoStore.status(settings.config),
    publicLogoUrl: await logoStore.publicLogoUrl(settings.config),
  });
});

router.put('/settings', requireAdmin, async (req, res) => {
  try {
    const changed = await settings.save(req.body?.values);
    audit('settings_changed', { username: req.admin.username, ip: req.ip, fields: changed });
    let tlsNote = null;
    if (changed.some(p => p.startsWith('tls.'))) {
      try {
        const applied = await tlsStore.applyFromConfig(settings.config);
        if (applied.applied) {
          tlsNote = 'HTTPS certificate written for nginx. Restart nginx: docker compose restart nginx';
          audit('https_cert_applied', {
            username: req.admin.username,
            ip: req.ip,
            validTo: applied.meta?.validTo,
          });
        } else {
          tlsNote = applied.reason;
        }
      } catch (e) {
        return res.status(400).json({ error: `HTTPS certificate: ${e.message}` });
      }
    }
    if (changed.includes('branding.logoUrl') || changed.some(p => p.startsWith('branding.logo'))) {
      try { await logoStore.applyFromConfig(settings.config); } catch { /* upload handles write */ }
    }
    res.json({
      ok: true,
      tlsNote,
      tlsStatus: await tlsStore.status(settings.config),
      brandingStatus: await logoStore.status(settings.config),
      publicLogoUrl: await logoStore.publicLogoUrl(settings.config),
      ...settings.forAdmin(),
    });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

router.post('/branding/logo', requireAdmin, async (req, res) => {
  try {
    const { data, filename } = req.body || {};
    if (typeof data !== 'string' || !data) return res.status(400).json({ error: 'No file data.' });
    const buf = Buffer.from(data, 'base64');
    let mime = logoStore.mimeFromBuffer(buf, String(filename || ''));
    if (!mime && String(filename || '').toLowerCase().endsWith('.svg')) mime = 'image/svg+xml';
    if (!mime) return res.status(400).json({ error: 'Unsupported image type. Use SVG, PNG, JPEG, WebP, or GIF.' });
    await settings.save({
      'branding.logoData': buf.toString('base64'),
      'branding.logoMime': mime,
      'branding.logoUrl': '',
    });
    const disk = await logoStore.writeCustomLogo(buf, mime);
    audit('settings_changed', { username: req.admin.username, ip: req.ip, fields: ['branding.logo'] });
    res.json({
      ok: true,
      brandingStatus: await logoStore.status(settings.config),
      publicLogoUrl: await logoStore.publicLogoUrl(settings.config),
      message: disk.diskWritten
        ? 'Logo saved. Refresh the password reset page to see it.'
        : 'Logo saved in settings (disk is read-only in Docker; served from database).',
    });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

router.delete('/branding/logo', requireAdmin, async (req, res) => {
  try {
    await logoStore.clearCustomLogo();
    await settings.save({ 'branding.logoData': '', 'branding.logoMime': '' });
    audit('settings_changed', { username: req.admin.username, ip: req.ip, fields: ['branding.logo_cleared'] });
    res.json({
      ok: true,
      brandingStatus: await logoStore.status(settings.config),
      publicLogoUrl: await logoStore.publicLogoUrl(settings.config),
      message: 'Custom logo removed. Using logo URL or default logo.svg.',
    });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

router.post('/tls/apply', requireAdmin, async (req, res) => {
  try {
    const applied = await tlsStore.applyFromConfig(settings.config);
    if (!applied.applied) return res.status(400).json({ error: applied.reason });
    audit('https_cert_applied', {
      username: req.admin.username,
      ip: req.ip,
      validTo: applied.meta?.validTo,
    });
    const tlsStatus = await tlsStore.status(settings.config);
    res.json({
      message:
        `Certificate files updated on disk (${applied.meta?.subject || 'OK'}). `
        + 'You must restart nginx on the server or the browser will still show the old certificate (e.g. localhost). '
        + 'Run: docker-compose restart nginx',
      tlsStatus,
      meta: applied.meta,
    });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

router.post('/password', requireAdmin, async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  const [rows] = await pool.query('SELECT password_hash FROM admins WHERE id = ?', [req.admin.adminId]);
  const fail = (failedReason, note, error) => {
    audit('admin_password_change_failed', {
      username: req.admin.username,
      passwordChanged: false,
      failedReason,
      note,
      ip: req.ip,
    });
    return res.status(400).json({ error });
  };
  if (!rows[0] || typeof currentPassword !== 'string' || !(await verifyPassword(currentPassword, rows[0].password_hash))) {
    return fail('wrong_current_password', 'Admin password not changed — current password incorrect.', 'Current password is incorrect.');
  }
  const problem = passwordProblem(newPassword, req.admin.username);
  if (problem) return fail('policy_validation', `Admin password not changed — ${problem}`, problem);
  if (newPassword === currentPassword) {
    return fail('same_password', 'Admin password not changed — new password must differ.', 'New password must differ from the current one.');
  }

  await pool.query('UPDATE admins SET password_hash = ?, must_change = 0 WHERE id = ?',
    [await hashPassword(newPassword), req.admin.adminId]);
  for (const [t, s] of sessions) if (s.adminId === req.admin.adminId && t !== req.token) sessions.delete(t);
  audit('admin_password_changed', {
    username: req.admin.username,
    passwordChanged: true,
    note: 'Admin password changed successfully.',
    ip: req.ip,
  });
  res.json({ ok: true });
});

router.post('/test-ad', requireAdmin, async (req, res) => {
  if (!settings.isConfigured()) return res.status(400).json({ error: 'Save the AD URL, Base DN, service account and password first.' });
  try { await ad.testConnection(); res.json({ message: 'Connected and bound to AD successfully.' }); }
  catch (e) {
    let msg = e.message || e.code || String(e);
    if (/self[- ]signed certificate/i.test(msg)) {
      msg += ' — set LDAPS certificate trust to "trust-self-signed", or paste the DC/CA PEM under Active Directory and use "strict".';
    }
    res.status(400).json({ error: 'AD connection failed: ' + msg });
  }
});

router.post('/test-sms', requireAdmin, async (req, res) => {
  const { number } = req.body || {};
  if (typeof number !== 'string' || !/^[+\d\s\-()]{6,20}$/.test(number)) return res.status(400).json({ error: 'Enter a valid mobile number.' });
  try {
    const cfg = require('./config').config;
    const len = cfg.otp.length || 6;
    const testOtp = String(Math.floor(Math.random() * 10 ** len)).padStart(len, '0');
    await sms.sendOtp(number, testOtp);
    audit('test_otp_sent', {
      username: req.admin.username,
      loginId: number,
      mobile: sms.mask(number),
      otp: testOtp,
      validMinutes: 5,
      ip: req.ip,
    });
    const via = cfg.sms.provider;
    res.json({ message: `Test OTP sent via "${via}" to ${sms.mask(number)} (valid 5 min). See Audit log for OTP.` });
  } catch (e) { res.status(400).json({ error: 'SMS failed: ' + e.message }); }
});

function auditLogQuery(q, limit) {
  let sql = 'SELECT id, ts, event, username, login_id, ip, details FROM audit_log';
  const params = [];
  const term = typeof q === 'string' ? q.trim().slice(0, 200) : '';
  if (term) {
    const safe = term.replace(/[%_\\]/g, '');
    const like = `%${safe}%`;
    sql += ' WHERE (username LIKE ? OR login_id LIKE ? OR details LIKE ?)';
    params.push(like, like, like);
  }
  sql += ' ORDER BY id DESC LIMIT ?';
  params.push(limit);
  return { sql, params };
}

router.get('/audit', requireAdmin, async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit, 10) || 100, 500);
  const { sql, params } = auditLogQuery(req.query.q, limit);
  const [rows] = await pool.query(sql, params);
  res.json({ rows });
});

router.get('/audit/export', requireAdmin, async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit, 10) || 10000, 10000);
  const { sql, params } = auditLogQuery(req.query.q, limit);
  const [rows] = await pool.query(sql, params);
  const stamp = new Date().toISOString().slice(0, 10);
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="audit-log-${stamp}.csv"`);
  res.send(auditRowsToCsv(rows));
});

module.exports = router;
