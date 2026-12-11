require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const settings = require('./config');
const { config } = settings;
const db = require('./db');
const adminRouter = require('./admin');
const ad = require('./ad');
const otp = require('./otp');
const sms = require('./sms');
const { audit } = require('./audit');

if (!config.appSecret || config.appSecret.length < 32) {
  console.error('APP_SECRET env var is required (min 32 chars).'); process.exit(1);
}

const app = express();
if (config.trustProxy) app.set('trust proxy', 1);
app.use(helmet());
app.use(express.json({ limit: '256kb' }));
app.use(express.static(path.join(__dirname, '..', 'public')));
app.use('/api/admin', (req, res, next) => { res.set('Cache-Control', 'no-store'); next(); }, adminRouter);

const limiter = (max, windowMin = 15) => rateLimit({
  windowMs: windowMin * 60 * 1000, max, standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many requests. Try again later.' },
});

const USERNAME_RE = /^[A-Za-z0-9._@\-]{1,100}$/;

const REJECT_NOTES = {
  privileged: 'No SMS/Bridge call — AD adminCount=1 (privileged). Test with a normal user or set Allow privileged AD accounts = yes.',
  disabled: 'Account disabled in AD.',
  blocked_ou: 'User DN matches a blocked OU/DN part.',
  no_mobile: 'User told: mobile not registered — contact IT.',
  not_found: 'User told: account not found in AD.',
  ambiguous: 'User told: ambiguous login in AD.',
};

const USER_FACING_REJECT = {
  not_found: 'User not found. Check your username or email address, or contact IT.',
  ambiguous: 'Multiple accounts match this login. Contact IT for help.',
  no_mobile:
    'Mobile number is not registered for your account. Please contact IT to add your mobile number in Active Directory.',
};

function rejectReasonNote(reason) {
  return REJECT_NOTES[reason] || reason;
}

function userRejectResponse(reason) {
  const error = USER_FACING_REJECT[reason];
  if (!error) return null;
  return { status: 400, body: { error } };
}

function checkPassword(pw, sam) {
  if (typeof pw !== 'string') return 'Invalid password.';
  if (pw.length < config.passwordMinLength) return `Password must be at least ${config.passwordMinLength} characters.`;
  if (pw.length > 128) return 'Password is too long.';
  let classes = 0;
  if (/[a-z]/.test(pw)) classes++;
  if (/[A-Z]/.test(pw)) classes++;
  if (/\d/.test(pw)) classes++;
  if (/[^A-Za-z0-9]/.test(pw)) classes++;
  if (classes < 3) return 'Use at least 3 of: lowercase, uppercase, digits, symbols.';
  if (sam && pw.toLowerCase().includes(sam.toLowerCase())) return 'Password must not contain your username.';
  return null;
}

// Step 1: request an OTP. Some ineligible cases return a clear error; others stay generic (no enumeration).
app.post('/api/otp/request', limiter(10), async (req, res) => {
  const { username } = req.body || {};
  const generic = (requestId) => res.json({
    requestId,
    message: 'If the account is eligible, an OTP has been sent to the registered mobile number.',
  });

  if (typeof username !== 'string' || !USERNAME_RE.test(username)) {
    return res.status(400).json({ error: 'Enter a valid username.' });
  }

  if (!settings.isConfigured()) {
    return res.status(503).json({ error: 'Service is not configured yet. Contact the IT helpdesk.' });
  }

  try {
    const wait = otp.cooldownRemaining(username);
    if (wait > 0) return res.status(429).json({ error: `Please wait ${wait}s before requesting another OTP.` });

    const { user, reason } = await ad.findUser(username);
    if (!user) {
      audit('otp_request_rejected', {
        username,
        loginId: username,
        reason,
        note: rejectReasonNote(reason),
        ip: req.ip,
      });
      const userMsg = userRejectResponse(reason);
      if (userMsg) return res.status(userMsg.status).json(userMsg.body);
      return generic(crypto.randomUUID());
    }

    const { requestId, otp: code } = otp.create(user);
    await sms.sendOtp(user.mobile, code);
    audit('otp_sent', {
      username: user.sam,
      loginId: username,
      mobile: sms.mask(user.mobile),
      otp: code,
      validMinutes: 5,
      ip: req.ip,
    });
    return generic(requestId);
  } catch (err) {
    audit('otp_request_error', { username, loginId: username, error: err.message, ip: req.ip });
    return res.status(500).json({ error: 'Unable to process the request. Contact the IT helpdesk.' });
  }
});

// Step 2: verify the OTP, get a short-lived single-use reset token.
app.post('/api/otp/verify', limiter(20), (req, res) => {
  const { requestId, otp: code } = req.body || {};
  if (typeof requestId !== 'string' || !/^\d{4,10}$/.test(String(code || ''))) {
    return res.status(400).json({ error: 'Invalid request.' });
  }
  const r = otp.verify(requestId, code);
  if (!r.ok) {
    audit('otp_verify_failed', { reason: r.reason, ip: req.ip });
    const msg = r.reason === 'expired' ? 'OTP expired. Request a new one.'
      : r.reason === 'locked' ? 'Too many attempts. Request a new OTP.'
      : 'Invalid OTP.';
    return res.status(400).json({ error: msg, attemptsLeft: r.attemptsLeft });
  }
  audit('otp_verified', { username: r.sam, ip: req.ip });
  res.json({ resetToken: r.resetToken });
});

function auditUserPasswordReset(username, { passwordChanged, failedReason, note, ip, accountUnlocked, unlockFailedReason }) {
  const payload = {
    username,
    loginId: username,
    passwordChanged: !!passwordChanged,
    ip,
    ...(accountUnlocked !== undefined ? { accountUnlocked: !!accountUnlocked } : {}),
    ...(unlockFailedReason ? { unlockFailedReason } : {}),
    ...(passwordChanged
      ? { note: note || 'Password changed in Active Directory.' }
      : { failedReason: failedReason || 'unknown', note: note || failedReason || 'Password was not changed.' }),
  };
  audit(passwordChanged ? 'password_reset_success' : 'password_reset_failed', payload);
}

// Step 3: set the new password in AD.
app.post('/api/password/reset', limiter(10), async (req, res) => {
  const { resetToken, newPassword } = req.body || {};
  if (typeof resetToken !== 'string') {
    audit('password_reset_failed', {
      passwordChanged: false,
      failedReason: 'invalid_request',
      note: 'Password not changed — invalid reset request.',
      ip: req.ip,
    });
    return res.status(400).json({ error: 'Invalid request.' });
  }

  const t = otp.consumeToken(resetToken);
  if (!t) {
    audit('password_reset_failed', {
      passwordChanged: false,
      failedReason: 'session_expired',
      note: 'Password not changed — reset session expired or already used.',
      ip: req.ip,
    });
    return res.status(400).json({ error: 'Session expired. Start again.' });
  }

  const problem = checkPassword(newPassword, t.sam);
  if (problem) {
    auditUserPasswordReset(t.sam, {
      passwordChanged: false,
      failedReason: 'policy_validation',
      note: `Password not changed — ${problem}`,
      ip: req.ip,
    });
    return res.status(400).json({ error: problem });
  }

  try {
    const { unlocked, unlockSkipped } = await ad.resetPassword(t.dn, newPassword);
    let note = 'Password changed in Active Directory.';
    if (unlocked) note += ' Account unlocked.';
    else if (unlockSkipped) note += ' Account unlock skipped (setting off).';
    auditUserPasswordReset(t.sam, {
      passwordChanged: true,
      accountUnlocked: unlocked ? true : unlockSkipped ? undefined : false,
      note,
      ip: req.ip,
    });
    const msg = unlocked
      ? 'Password reset successfully. Your account has been unlocked. You can now sign in.'
      : 'Password reset successfully. You can now sign in.';
    res.json({ message: msg });
  } catch (err) {
    const unlockFailed = err.code === 'UNLOCK_FAILED';
    auditUserPasswordReset(t.sam, {
      passwordChanged: false,
      failedReason: unlockFailed ? 'unlock_failed' : (err.code || err.name || 'ad_error'),
      note: unlockFailed
        ? `Password not changed — could not unlock account: ${err.message || err}`
        : `Password not changed — AD error: ${err.message || err}`,
      accountUnlocked: false,
      ip: req.ip,
    });
    const userMsg = unlockFailed
      ? 'Unable to complete password reset. Please try again in a few minutes.'
      : 'Password was rejected by the domain policy (complexity or history). Choose a different one.';
    res.status(400).json({ error: userMsg });
  }
});

app.get('/healthz', (_req, res) => res.json({ ok: true }));

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal error.' });
});

(async () => {
  await db.init();
  await settings.load();
  try {
    const tlsStore = require('./tls-store');
    const applied = await tlsStore.applyFromConfig(config);
    if (applied.applied) console.log('HTTPS certificate files written for nginx');
  } catch (e) {
    console.warn('HTTPS certificate not applied on startup:', e.message);
  }
  app.listen(config.port, () => console.log(`AD password reset listening on :${config.port}`));
})().catch(e => { console.error('Startup failed:', e.message); process.exit(1); });
