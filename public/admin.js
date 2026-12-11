(() => {
  const $ = id => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const e = Object.assign(document.createElement(tag), props);
    kids.forEach(k => e.append(k));
    return e;
  };
  const say = (id, t, ok) => { const n = $(id); n.textContent = t; n.className = ok ? 'ok' : 'err'; };

  async function api(method, url, body) {
    const r = await fetch('/api/admin' + url, {
      method, credentials: 'same-origin',
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { const err = new Error(d.error || 'Request failed.'); err.status = r.status; throw err; }
    return d;
  }

  let loggedIn = false, model = null;

  // ---------- login ----------
  $('adminBtn').onclick = async () => {
    if (loggedIn) return openPanel();
    try { const me = await api('GET', '/me'); loggedIn = true; afterLogin(me); }
    catch { $('loginMsg').textContent = ''; $('loginModal').hidden = false; $('au').focus(); }
  };
  $('loginCancel').onclick = () => { $('loginModal').hidden = true; };
  $('loginForm').onsubmit = async e => {
    e.preventDefault();
    try {
      const me = await api('POST', '/login', { username: $('au').value.trim(), password: $('ap').value });
      $('ap').value = ''; $('loginModal').hidden = true; loggedIn = true; afterLogin(me);
    } catch (x) { $('loginMsg').textContent = x.message; }
  };
  function afterLogin(me) {
    $('adminBtn').textContent = 'Admin Panel';
    $('whoami').textContent = me.username;
    $('mustChange').hidden = !me.mustChange;
    openPanel();
  }
  function openPanel() { $('adminPanel').hidden = false; loadSettings(); }
  $('closePanel').onclick = () => { $('adminPanel').hidden = true; };
  $('logoutBtn').onclick = async () => {
    try { await api('POST', '/logout', {}); } catch { /* ignore */ }
    loggedIn = false; $('adminPanel').hidden = true; $('adminBtn').textContent = 'Admin Login';
  };
  const expired = () => { loggedIn = false; $('adminPanel').hidden = true; $('adminBtn').textContent = 'Admin Login'; $('loginMsg').textContent = 'Session expired. Sign in again.'; $('loginModal').hidden = false; };

  // ---------- tabs ----------
  document.querySelectorAll('.tab').forEach(t => t.onclick = () => {
    document.querySelectorAll('.tab').forEach(x => x.classList.toggle('active', x === t));
    document.querySelectorAll('.tabpane').forEach(p => p.classList.toggle('active', p.id === t.dataset.tab));
    if (t.dataset.tab === 'tAudit') loadAudit();
  });

  // ---------- settings (form is generated from the server's field catalogue) ----------
  function renderTlsStatus() {
    const node = $('tlsStatus');
    if (!node || !model?.tlsStatus) { if (node) node.textContent = ''; return; }
    const s = model.tlsStatus;
    const parts = [];
    parts.push(s.stored ? 'Saved in settings' : 'Not saved in settings yet');
    parts.push(s.disk?.fullchain && s.disk?.privkey ? 'PEM files on disk: yes' : 'PEM files on disk: no');
    if (s.meta?.subject) parts.push(`saved cert: ${s.meta.subject}`);
    if (s.diskMeta?.subject) parts.push(`on-disk cert (what nginx reads after restart): ${s.diskMeta.subject}`);
    if (s.filesMatchStored) parts.push('disk matches saved');
    else if (s.stored && s.diskMeta) parts.push('disk does NOT match saved — Save + Apply again');
    if (s.reloadNginxHint) parts.push(s.reloadNginxHint);
    node.textContent = parts.join(' · ');
    node.className = s.stored && s.diskMeta && !s.filesMatchStored ? 'help err' : 'help';
  }

  async function loadSettings() {
    try { model = await api('GET', '/settings'); renderSettings(); renderTlsStatus(); }
    catch (x) { if (x.status === 401) expired(); else say('settingsMsg', x.message); }
  }

  function renderSettings() {
    const form = $('settingsForm'); form.replaceChildren();
    const groups = {};
    model.fields.forEach(f => (groups[f.group] ||= []).push(f));
    for (const [name, fields] of Object.entries(groups)) {
      const grid = el('div', { className: 'grid' });
      fields.forEach(f => {
        let input;
        if (f.type === 'select') {
          input = el('select'); f.options.forEach(o => input.append(el('option', { value: o, textContent: o })));
        } else if (f.type === 'textarea') {
          input = el('textarea', { spellcheck: false });
          if (f.path.startsWith('tls.')) input.rows = 8;
        }
        else input = el('input', { type: f.type === 'password' ? 'password' : f.type === 'int' ? 'number' : 'text' });
        input.id = 'f_' + f.path; input.dataset.path = f.path;
        if (f.type === 'int') { input.min = f.min; input.max = f.max; }
        if (f.ph) input.placeholder = f.ph;
        if (f.secret) { input.autocomplete = 'new-password'; input.placeholder = model.secretsSet[f.path] ? '•••••••• (saved — leave blank to keep)' : 'Not set'; }
        else input.value = model.values[f.path] ?? '';
        const wrap = el('div', {}, el('label', { htmlFor: input.id, textContent: f.label }), input);
        if (f.help) wrap.append(el('div', { className: 'help', textContent: f.help }));
        grid.append(wrap);
      });
      form.append(el('fieldset', {}, el('legend', { textContent: name }), grid));
    }
  }

  function collect() {
    const values = {};
    document.querySelectorAll('#settingsForm [data-path]').forEach(i => { values[i.dataset.path] = i.value; });
    return values;
  }

  async function guarded(btn, msgId, fn) {
    btn.disabled = true; say(msgId, '');
    try { await fn(); } catch (x) { if (x.status === 401) expired(); else say(msgId, x.message); }
    finally { btn.disabled = false; }
  }

  $('saveSettings').onclick = e => guarded(e.target, 'settingsMsg', async () => {
    model = await api('PUT', '/settings', { values: collect() });
    renderSettings();
    renderTlsStatus();
    const msg = model.tlsNote ? `Settings saved. ${model.tlsNote}` : 'Settings saved.';
    say('settingsMsg', msg, true);
  });
  $('applyHttps').onclick = e => guarded(e.target, 'settingsMsg', async () => {
    model = await api('PUT', '/settings', { values: collect() });
    renderSettings();
    const d = await api('POST', '/tls/apply', {});
    model.tlsStatus = d.tlsStatus;
    renderTlsStatus();
    say('settingsMsg', d.message, true);
  });
  $('testAd').onclick = e => guarded(e.target, 'settingsMsg', async () => {
    say('settingsMsg', 'Testing…', true);
    say('settingsMsg', (await api('POST', '/test-ad', {})).message, true);
  });
  $('testSms').onclick = e => guarded(e.target, 'settingsMsg', async () => {
    say('settingsMsg', (await api('POST', '/test-sms', { number: $('testNum').value.trim() })).message, true);
  });

  // ---------- change password ----------
  $('pwForm').onsubmit = async e => {
    e.preventDefault();
    if ($('np').value !== $('np2').value) return say('pwMsg', 'New passwords do not match.');
    try {
      await api('POST', '/password', { currentPassword: $('cp').value, newPassword: $('np').value });
      e.target.reset(); $('mustChange').hidden = true; say('pwMsg', 'Password changed. Other sessions were signed out.', true);
    } catch (x) { if (x.status === 401) expired(); else say('pwMsg', x.message); }
  };

  // ---------- audit ----------
  const PASSWORD_EVENTS = new Set([
    'password_reset_success', 'password_reset_failed',
    'admin_password_changed', 'admin_password_change_failed',
  ]);

  function auditPasswordChanged(event, raw) {
    if (event === 'password_reset_success' || event === 'admin_password_changed') return 'Yes';
    if (event === 'password_reset_failed' || event === 'admin_password_change_failed') return 'No';
    if (!raw) return '';
    try {
      if (JSON.parse(raw).passwordChanged === true) return 'Yes';
      if (JSON.parse(raw).passwordChanged === false) return 'No';
    } catch { /* ignore */ }
    return '';
  }

  function formatAuditDetails(event, raw) {
    if (!raw) return '';
    try {
      const o = JSON.parse(raw);
      if (event === 'otp_request_rejected') {
        return o.note || o.reason || raw;
      }
      if (PASSWORD_EVENTS.has(event) || o.passwordChanged !== undefined) {
        const parts = [];
        if (o.note) parts.push(o.note);
        if (o.accountUnlocked === true) parts.push('accountUnlocked: yes');
        if (o.accountUnlocked === false && o.unlockFailedReason) parts.push(`accountUnlocked: no (${o.unlockFailedReason})`);
        if (o.failedReason) parts.push(`failedReason: ${o.failedReason}`);
        if (o.error && !o.failedReason) parts.push(`error: ${o.error}`);
        return parts.join(' · ') || raw;
      }
      const skip = new Set(['otp', 'note', 'passwordChanged', 'failedReason']);
      const parts = Object.entries(o)
        .filter(([k]) => !skip.has(k))
        .map(([k, v]) => `${k}: ${v}`);
      return parts.join(' · ');
    } catch {
      return raw;
    }
  }

  function auditOtp(raw) {
    if (!raw) return '';
    try { return JSON.parse(raw).otp || ''; } catch { return ''; }
  }

  async function loadAudit() {
    const t = $('auditTable'); t.replaceChildren();
    const q = $('auditSearch').value.trim();
    const url = '/audit?limit=200' + (q ? '&q=' + encodeURIComponent(q) : '');
    try {
      const { rows } = await api('GET', url);
      const headers = ['Time', 'Event', 'User', 'Login / email', 'OTP', 'Password changed', 'IP', 'Details'];
      t.append(el('tr', {}, ...headers.map(h => el('th', { textContent: h }))));
      rows.forEach(r => t.append(el('tr', {}, ...[
        new Date(r.ts).toLocaleString(),
        r.event,
        r.username || '',
        r.login_id || '',
        auditOtp(r.details),
        auditPasswordChanged(r.event, r.details),
        r.ip || '',
        formatAuditDetails(r.event, r.details),
      ].map(v => el('td', { textContent: v })))));
    } catch (x) { if (x.status === 401) expired(); else t.append(el('tr', {}, el('td', { textContent: x.message }))); }
  }
  $('refreshAudit').onclick = loadAudit;
  $('searchAudit').onclick = loadAudit;
  $('auditSearch').onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); loadAudit(); } };

  $('exportAudit').onclick = async () => {
    const q = $('auditSearch').value.trim();
    const url = '/api/admin/audit/export' + (q ? '?q=' + encodeURIComponent(q) : '');
    try {
      const r = await fetch(url, { credentials: 'same-origin' });
      if (!r.ok) {
        const d = await r.json().catch(() => ({}));
        const err = new Error(d.error || 'Export failed.');
        err.status = r.status;
        throw err;
      }
      const blob = await r.blob();
      const stamp = new Date().toISOString().slice(0, 10);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `audit-log-${stamp}.csv`;
      document.body.append(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(a.href);
    } catch (x) {
      if (x.status === 401) expired();
      else alert(x.message || 'Export failed.');
    }
  };
})();
