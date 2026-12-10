const { pool } = require('./db');

/** Audit trail in MySQL (+ stdout). OTPs are stored in DB details for admin review only — not printed to stdout. */
function audit(event, details = {}) {
  const { username, ip, loginId, ...rest } = details;
  const forConsole = { ...rest };
  if (forConsole.otp) forConsole.otp = '[stored-in-audit-db]';
  console.log('[audit]', JSON.stringify({ event, username, loginId, ip, ...forConsole }));
  pool.query(
    'INSERT INTO audit_log (event, username, login_id, ip, details) VALUES (?, ?, ?, ?, ?)',
  [event, username ? String(username).slice(0, 100) : null,
      loginId ? String(loginId).slice(0, 255) : null,
      ip || null,
      Object.keys(rest).length ? JSON.stringify(rest).slice(0, 4000) : null])
    .catch(e => console.error('audit write failed:', e.message));
}

module.exports = { audit };