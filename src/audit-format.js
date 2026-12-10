const PASSWORD_EVENTS = new Set([
  'password_reset_success', 'password_reset_failed',
  'admin_password_changed', 'admin_password_change_failed',
]);

function parseDetails(raw) {
  if (!raw) return {};
  try { return JSON.parse(raw); } catch { return {}; }
}

function auditOtp(detailsRaw) {
  return parseDetails(detailsRaw).otp || '';
}

function auditPasswordChanged(event, detailsRaw) {
  if (event === 'password_reset_success' || event === 'admin_password_changed') return 'Yes';
  if (event === 'password_reset_failed' || event === 'admin_password_change_failed') return 'No';
  const o = parseDetails(detailsRaw);
  if (o.passwordChanged === true) return 'Yes';
  if (o.passwordChanged === false) return 'No';
  return '';
}

function auditDetailsText(event, detailsRaw) {
  if (!detailsRaw) return '';
  const o = parseDetails(detailsRaw);
  if (event === 'otp_request_rejected') return o.note || o.reason || detailsRaw;
  if (PASSWORD_EVENTS.has(event) || o.passwordChanged !== undefined) {
    const parts = [];
    if (o.note) parts.push(o.note);
    if (o.accountUnlocked === true) parts.push('accountUnlocked: yes');
    if (o.accountUnlocked === false && o.unlockFailedReason) parts.push(`accountUnlocked: no (${o.unlockFailedReason})`);
    if (o.failedReason) parts.push(`failedReason: ${o.failedReason}`);
    if (o.error && !o.failedReason) parts.push(`error: ${o.error}`);
    return parts.join(' · ') || detailsRaw;
  }
  const skip = new Set(['otp', 'note', 'passwordChanged', 'failedReason']);
  return Object.entries(o)
    .filter(([k]) => !skip.has(k))
    .map(([k, v]) => `${k}: ${v}`)
    .join(' · ') || detailsRaw;
}

function csvCell(value) {
  const v = String(value ?? '');
  if (/[",\n\r]/.test(v)) return `"${v.replace(/"/g, '""')}"`;
  return v;
}

function auditRowsToCsv(rows) {
  const header = [
    'Time', 'Event', 'User', 'Login / email', 'OTP', 'Password changed', 'IP', 'Details',
  ];
  const lines = [header.map(csvCell).join(',')];
  for (const r of rows) {
    lines.push([
      r.ts instanceof Date ? r.ts.toISOString() : r.ts,
      r.event,
      r.username || '',
      r.login_id || '',
      auditOtp(r.details),
      auditPasswordChanged(r.event, r.details),
      r.ip || '',
      auditDetailsText(r.event, r.details),
    ].map(csvCell).join(','));
  }
  return '\uFEFF' + lines.join('\r\n') + '\r\n';
}

module.exports = {
  auditOtp,
  auditPasswordChanged,
  auditDetailsText,
  auditRowsToCsv,
};