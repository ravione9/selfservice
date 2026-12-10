const { config } = require('./config');

function normalize(number) {
  let n = String(number).replace(/[\s\-()]/g, '');
  if (n.startsWith('00')) n = '+' + n.slice(2);
  if (!n.startsWith('+')) n = config.sms.defaultCountryCode + n.replace(/^0+/, '');
  return n;
}

/** Bridge API expects e.g. +91-7737436261 (country code, dash, national number). */
function formatBridgeMobile(number) {
  const n = normalize(number);
  const cc = String(config.sms.defaultCountryCode || '+91').replace(/\s/g, '');
  if (cc && n.startsWith(cc) && n.length > cc.length) {
    return `${cc}-${n.slice(cc.length)}`;
  }
  const m = n.match(/^(\+\d{1,3})(\d+)$/);
  if (m) return `${m[1]}-${m[2]}`;
  return n;
}

function mask(number) {
  const n = normalize(number);
  return n.slice(0, 3) + '*'.repeat(Math.max(0, n.length - 5)) + n.slice(-2);
}

function jwtExpSec(token) {
  try {
    const part = String(token).split('.')[1];
    if (!part) return 0;
    const payload = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
    return typeof payload.exp === 'number' ? payload.exp : 0;
  } catch {
    return 0;
  }
}

let bridgeToken = null;
let bridgeTokenExp = 0;
let bridgeCacheKey = '';

function bridgeSettingsKey() {
  return `${config.sms.bridgeAuthUrl}\0${config.sms.bridgeSeedToken}`;
}

function clearBridgeTokenCache() {
  bridgeToken = null;
  bridgeTokenExp = 0;
  bridgeCacheKey = '';
}

async function fetchBridgeToken() {
  const key = bridgeSettingsKey();
  if (key !== bridgeCacheKey) clearBridgeTokenCache();
  bridgeCacheKey = key;

  const now = Math.floor(Date.now() / 1000);
  if (bridgeToken && bridgeTokenExp > now + 60) return bridgeToken;

  const { bridgeAuthUrl, bridgeSeedToken } = config.sms;
  if (!bridgeAuthUrl || !bridgeSeedToken) {
    throw new Error('Bridge auth URL and seed token are required.');
  }

  const res = await fetch(bridgeAuthUrl, {
    method: 'GET',
    headers: { seed_token: bridgeSeedToken },
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`Bridge auth error ${res.status}${text ? ': ' + text.slice(0, 200) : ''}`);
  }

  let token = text.trim();
  try {
    const data = JSON.parse(text);
    token = data.token || data.access_token || data.authToken || data.data?.token || token;
  } catch { /* plain JWT string */ }
  if (!token || token.length < 20) throw new Error('Bridge auth returned no token.');

  bridgeToken = token;
  bridgeTokenExp = jwtExpSec(token) || now + 23 * 3600;
  return bridgeToken;
}

async function postBridgeOtp(mobile, otp, token) {
  const { bridgeSendUrl } = config.sms;
  if (!bridgeSendUrl) throw new Error('Bridge send URL is required.');

  return fetch(bridgeSendUrl, {
    method: 'POST',
    headers: {
      token,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      payload: {
        mobile,
        otp: String(otp),
        communication_type: 'transactional',
      },
    }),
  });
}

async function sendViaBridge(to, otp) {
  const mobile = formatBridgeMobile(to);
  let token = await fetchBridgeToken();
  let res = await postBridgeOtp(mobile, otp, token);

  if (res.status === 401 || res.status === 403) {
    clearBridgeTokenCache();
    token = await fetchBridgeToken();
    res = await postBridgeOtp(mobile, otp, token);
  }
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`Bridge SMS error ${res.status}${errText ? ': ' + errText.slice(0, 200) : ''}`);
  }
}

async function send(to, message) {
  const number = normalize(to);
  const { provider } = config.sms;

  if (provider === 'console') {
    console.log(`[SMS:console] to=${mask(number)} message="${message}"`);
    return;
  }

  if (provider === 'twilio') {
    const { twilioSid, twilioToken, twilioFrom } = config.sms;
    const res = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${twilioSid}/Messages.json`, {
      method: 'POST',
      headers: {
        Authorization: 'Basic ' + Buffer.from(`${twilioSid}:${twilioToken}`).toString('base64'),
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ To: number, From: twilioFrom, Body: message }),
    });
    if (!res.ok) throw new Error(`Twilio error ${res.status}`);
    return;
  }

  if (provider === 'http') {
    const res = await fetch(config.sms.httpUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${config.sms.httpToken}` },
      body: JSON.stringify({ to: number, message }),
    });
    if (!res.ok) throw new Error(`SMS gateway error ${res.status}`);
    return;
  }

  if (provider === 'bridge') {
    const m = String(message).match(/\b(\d{4,10})\b/);
    if (!m) throw new Error('Bridge provider requires an OTP code (use sendOtp).');
    return sendViaBridge(number, m[1]);
  }

  throw new Error(`Unknown SMS provider "${provider}"`);
}

async function sendOtp(to, otp) {
  if (config.sms.provider === 'bridge') {
    return sendViaBridge(to, otp);
  }
  const ttlMin = Math.round(config.otp.ttl / 60);
  return send(
    to,
    `Your password reset code is ${otp}. Valid for ${ttlMin} min. Do not share it with anyone.`,
  );
}

module.exports = { send, sendOtp, mask, normalize, formatBridgeMobile, clearBridgeTokenCache };