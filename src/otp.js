const crypto = require('crypto');
const { config } = require('./config');

/** OTPs are always valid for 5 minutes only (policy). */
const OTP_VALID_MS = 5 * 60 * 1000;

// In-memory stores. For multiple instances, swap for Redis (same interface, with TTLs).
const requests = new Map(); // requestId -> {dn, sam, otpHash, expires, attempts, lastSent}
const tokens = new Map();   // tokenHash -> {dn, sam, expires}
const lastSentByUser = new Map(); // sam(lower) -> timestamp

const hmac = (value) => crypto.createHmac('sha256', config.otp.secret).update(value).digest('hex');
const safeEqual = (a, b) => {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

function generateOtp() {
  return String(crypto.randomInt(0, 10 ** config.otp.length)).padStart(config.otp.length, '0');
}

function cooldownRemaining(username) {
  const last = lastSentByUser.get(username.toLowerCase());
  if (!last) return 0;
  return Math.max(0, Math.ceil((last + config.otp.cooldown * 1000 - Date.now()) / 1000));
}

function create(user) {
  const requestId = crypto.randomUUID();
  const otp = generateOtp();
  requests.set(requestId, {
    dn: user.dn,
    sam: user.sam,
    otpHash: hmac(`${requestId}:${otp}`),
    expires: Date.now() + OTP_VALID_MS,
    attempts: 0,
  });
  lastSentByUser.set(user.sam.toLowerCase(), Date.now());
  return { requestId, otp };
}

/** Returns {ok, reason, resetToken}. A request can never be verified twice. */
function verify(requestId, otp) {
  const r = requests.get(requestId);
  if (!r) return { ok: false, reason: 'invalid' };
  if (Date.now() > r.expires) { requests.delete(requestId); return { ok: false, reason: 'expired' }; }
  r.attempts += 1;
  if (r.attempts > config.otp.maxAttempts) { requests.delete(requestId); return { ok: false, reason: 'locked' }; }

  if (!safeEqual(r.otpHash, hmac(`${requestId}:${String(otp)}`))) {
    return { ok: false, reason: 'invalid', attemptsLeft: config.otp.maxAttempts - r.attempts };
  }
  requests.delete(requestId);
  const resetToken = crypto.randomBytes(32).toString('hex');
  tokens.set(hmac(resetToken), { dn: r.dn, sam: r.sam, expires: Date.now() + config.otp.resetTokenTtl * 1000 });
  return { ok: true, resetToken, sam: r.sam };
}

/** Single-use: consumed on read. */
function consumeToken(resetToken) {
  const key = hmac(String(resetToken));
  const t = tokens.get(key);
  if (!t) return null;
  tokens.delete(key);
  return Date.now() > t.expires ? null : t;
}

// Fake request IDs for unknown users are not stored, so verify() fails the same way.

setInterval(() => {
  const now = Date.now();
  for (const [k, v] of requests) if (now > v.expires) requests.delete(k);
  for (const [k, v] of tokens) if (now > v.expires) tokens.delete(k);
  for (const [k, v] of lastSentByUser) if (now > v + config.otp.cooldown * 1000) lastSentByUser.delete(k);
}, 60 * 1000).unref();

module.exports = { create, verify, consumeToken, cooldownRemaining };
