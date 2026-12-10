const ldap = require('ldapjs');
const { config } = require('./config');

const UF_ACCOUNTDISABLE = 0x2;

// RFC 4515 filter escaping
function escapeFilter(s) {
  return String(s).replace(/[\\*()\0]/g, c => '\\' + c.charCodeAt(0).toString(16).padStart(2, '0'));
}

function parsePemCerts(pem) {
  if (!pem || !String(pem).trim()) return [];
  const blocks = String(pem).match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  return blocks ? blocks.map(b => b.trim()) : [String(pem).trim()];
}

function hostFromLdapUrl(url) {
  try {
    const normalized = String(url).replace(/^ldaps:/i, 'https:').replace(/^ldap:/i, 'http:');
    return new URL(normalized).hostname;
  } catch {
    return null;
  }
}

function ldapTlsOptions() {
  const trustSelfSigned = config.ad.tlsTrust === 'trust-self-signed';
  const tlsOptions = { rejectUnauthorized: !trustSelfSigned };
  if (!trustSelfSigned) {
    const certs = parsePemCerts(config.ad.caPem);
    if (certs.length) tlsOptions.ca = certs;
  }
  const servername = hostFromLdapUrl(config.ad.url);
  if (servername) tlsOptions.servername = servername;
  return tlsOptions;
}

function createClient() {
  const tlsOptions = ldapTlsOptions();
  const client = ldap.createClient({
    url: config.ad.url,
    tlsOptions,
    timeout: 10000,
    connectTimeout: 10000,
  });
  client.on('error', () => {}); // surfaced via operation callbacks
  return client;
}

const bind = (client) => new Promise((resolve, reject) =>
  client.bind(config.ad.bindDn, config.ad.bindPassword, err => (err ? reject(err) : resolve())));

const unbind = (client) => { try { client.unbind(() => {}); } catch (_) { /* ignore */ } };

function search(client, filter, attributes) {
  return new Promise((resolve, reject) => {
    const entries = [];
    client.search(config.ad.baseDn, { scope: 'sub', filter, attributes, sizeLimit: 2 }, (err, res) => {
      if (err) return reject(err);
      res.on('searchEntry', e => entries.push(e.pojo || e.object));
      res.on('error', e => (e.code === 4 ? resolve(entries) : reject(e))); // 4 = size limit
      res.on('end', () => resolve(entries));
    });
  });
}

function attr(entry, name) {
  const a = (entry.attributes || []).find(x => x.type.toLowerCase() === name.toLowerCase());
  return a && a.values && a.values[0];
}

/**
 * Look up a user by sAMAccountName or UPN.
 * Returns null when not found / ineligible. `reason` is for audit logs only.
 */
async function findUser(username) {
  const client = createClient();
  try {
    await bind(client);
    const u = escapeFilter(username);
    const filter = `(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=${u})(userPrincipalName=${u})))`;
    const entries = await search(client, filter,
      ['distinguishedName', 'sAMAccountName', config.ad.mobileAttr, 'userAccountControl', 'adminCount']);
    if (entries.length !== 1) return { user: null, reason: entries.length ? 'ambiguous' : 'not_found' };

    const e = entries[0];
    const dn = e.objectName || attr(e, 'distinguishedName');
    const uac = parseInt(attr(e, 'userAccountControl') || '0', 10);
    const mobile = attr(e, config.ad.mobileAttr);
    const adminCount = attr(e, 'adminCount');

    if (uac & UF_ACCOUNTDISABLE) return { user: null, reason: 'disabled' };
    if (adminCount === '1' && config.ad.allowPrivileged !== 'yes') return { user: null, reason: 'privileged' };
    const dnLower = String(dn).toLowerCase();
    const blocked = String(config.ad.blockedDnParts || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
    if (blocked.some(p => dnLower.includes(p))) return { user: null, reason: 'blocked_ou' };
    if (!mobile) return { user: null, reason: 'no_mobile' };

    return { user: { dn, sam: attr(e, 'sAMAccountName'), mobile } };
  } finally {
    unbind(client);
  }
}

function ldapModify(client, dn, change) {
  return new Promise((resolve, reject) =>
    client.modify(dn, change, err => (err ? reject(err) : resolve())));
}

/** Clear AD lockout (bad password lock). Needs “Unlock account” / write lockoutTime on the service account. */
async function unlockAccount(client, dn) {
  const unlock = new ldap.Change({
    operation: 'replace',
    modification: new ldap.Attribute({ type: 'lockoutTime', values: ['0'] }),
  });
  await ldapModify(client, dn, unlock);
  try {
    const clearBadPwd = new ldap.Change({
      operation: 'replace',
      modification: new ldap.Attribute({ type: 'badPwdCount', values: ['0'] }),
    });
    await ldapModify(client, dn, clearBadPwd);
  } catch {
    /* badPwdCount is best-effort; lockoutTime clear is what unlocks the account */
  }
}

/** Unlock (if enabled) then set a new password. Unlock runs first so a failed unlock does not leave a new password in place. */
async function resetPassword(dn, newPassword) {
  const unlockOnReset = config.ad.unlockOnReset !== 'no';
  const client = createClient();
  try {
    await bind(client);
    if (unlockOnReset) {
      try {
        await unlockAccount(client, dn);
      } catch (e) {
        const err = new Error(e.message || String(e));
        err.code = 'UNLOCK_FAILED';
        throw err;
      }
    }
    const change = new ldap.Change({
      operation: 'replace',
      modification: new ldap.Attribute({
        type: 'unicodePwd',
        values: [Buffer.from(`"${newPassword}"`, 'utf16le')],
      }),
    });
    await ldapModify(client, dn, change);
    return { unlocked: unlockOnReset, unlockSkipped: !unlockOnReset };
  } finally {
    unbind(client);
  }
}

/** Bind with the saved service account; used by the admin "Test connection" button. */
async function testConnection() {
  const client = createClient();
  try { await bind(client); } finally { unbind(client); }
}

module.exports = { findUser, resetPassword, testConnection };
