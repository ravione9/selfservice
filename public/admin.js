(() => {
  const $ = id => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const e = Object.assign(document.createElement(tag), props);
    kids.forEach(k => e.append(k));
    return e;
  };
  const say = (id, t, ok) => {
    const n = $(id);
    n.textContent = t;
    const base = id === 'settingsMsg' ? 'admin-savebar-msg' : 'admin-field-msg';
    n.className = t ? `${base} ${ok ? 'ok' : 'err'}` : base;
  };

  const PAGE_META = {
    tSettings: { title: 'Settings', sub: 'Configure AD, SMS, TLS, and policies' },
    tPassword: { title: 'Change password', sub: 'Protect the admin console with a strong credential' },
    tAudit: { title: 'Audit log', sub: 'Monitor OTP delivery, resets, and security events' },
  };

  async function api(method, url, body) {
    const r = await fetch('/api/admin' + url, {
      method, credentials: 'same-origin',
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      const msg = d.error
        || (r.status === 413 ? 'Upload too large. Use an image under 512 KB.' : null)
        || (r.status === 401 ? 'Session expired. Sign in again.' : null)
        || `Request failed (${r.status}).`;
      const err = new Error(msg);
      err.status = r.status;
      throw err;
    }
    return d;
  }

  let loggedIn = false, model = null;

  function switchTab(tabId, navBtn) {
    document.querySelectorAll('.admin-nav-item').forEach(x => {
      x.classList.toggle('active', x === navBtn || (!navBtn && x.dataset.tab === tabId));
    });
    const btn = navBtn || document.querySelector(`.admin-nav-item[data-tab="${tabId}"]`);
    document.querySelectorAll('.admin-page').forEach(p => p.classList.toggle('active', p.id === tabId));
    const meta = PAGE_META[tabId];
    if (meta) {
      $('adminPageTitle').textContent = meta.title;
      $('adminPageSubtitle').textContent = meta.sub;
    }
    $('settingsSavebar')?.classList.toggle('is-visible', tabId === 'tSettings');
    const auditOn = tabId === 'tAudit';
    document.querySelector('.admin-scroll')?.classList.toggle('admin-scroll--audit', auditOn);
    document.querySelector('.admin-shell')?.classList.toggle('admin-shell--audit', auditOn);
    if (tabId === 'tAudit') loadAudit();
    if (tabId === 'tPassword') loadAdminPasswordPolicy();
  }

  let adminPasswordPolicy = null;
  let adminPolicyRefresh = null;
  async function loadAdminPasswordPolicy() {
    try {
      if (!adminPasswordPolicy) {
        adminPasswordPolicy = await PasswordPolicyUI.fetchPolicy();
        PasswordPolicyUI.renderList($('adminPolicyList'), adminPasswordPolicy);
      }
      adminPolicyRefresh = PasswordPolicyUI.wire({
        policy: adminPasswordPolicy,
        listEl: $('adminPolicyList'),
        pwInput: $('np'),
        confirmInput: $('np2'),
        samAccount: () => $('whoami').textContent,
        submitBtn: $('adminPwBtn'),
      });
    } catch { /* ignore */ }
  }

  function showAdminShell(on) {
    $('adminPanel').hidden = !on;
    document.body.classList.toggle('admin-open', on);
  }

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
    } catch (x) { say('loginMsg', x.message); }
  };
  function afterLogin(me) {
    $('adminBtn').textContent = 'Admin console';
    $('whoami').textContent = me.username;
    openPanel();
  }
  function openPanel() {
    showAdminShell(true);
    loadSettings();
    const active = document.querySelector('.admin-nav-item.active');
    switchTab(active?.dataset.tab || 'tSettings', active);
  }
  $('closePanel').onclick = () => showAdminShell(false);
  $('logoutBtn').onclick = async () => {
    try { await api('POST', '/logout', {}); } catch { /* ignore */ }
    loggedIn = false;
    showAdminShell(false);
    $('adminBtn').textContent = 'Admin';
  };
  const expired = () => {
    loggedIn = false;
    showAdminShell(false);
    $('adminBtn').textContent = 'Admin';
    say('loginMsg', 'Session expired. Sign in again.');
    $('loginModal').hidden = false;
  };

  document.querySelectorAll('.admin-nav-item').forEach(t => {
    t.onclick = () => switchTab(t.dataset.tab, t);
  });
  document.querySelectorAll('[data-goto]').forEach(b => {
    b.onclick = () => switchTab(b.dataset.goto);
  });

  function renderTlsStatus() {
    const node = $('tlsStatus');
    if (!node || !model?.tlsStatus) { if (node) node.textContent = ''; return; }
    const s = model.tlsStatus;
    const parts = [];
    parts.push(s.stored ? 'Saved in settings' : 'Not saved in settings yet');
    parts.push(s.disk?.fullchain && s.disk?.privkey ? 'PEM files on disk: yes' : 'PEM files on disk: no');
    if (s.meta?.subject) parts.push(`saved cert: ${s.meta.subject}`);
    if (s.diskMeta?.subject) parts.push(`on-disk cert (nginx after restart): ${s.diskMeta.subject}`);
    if (s.filesMatchStored) parts.push('disk matches saved');
    else if (s.stored && s.diskMeta) parts.push('disk does NOT match saved — Save + Apply again');
    if (s.reloadNginxHint) parts.push(s.reloadNginxHint);
    node.textContent = parts.join(' · ');
    node.className = s.stored && s.diskMeta && !s.filesMatchStored ? 'tls-status err' : 'tls-status';
  }

  const SECTION_INTROS = {
    'Active Directory':
      'Order: LDAPS URL → base DN → service account (delegate reset/unlock, not Domain Admin) → trust & filters.',
    OTP: 'OTP validity is fixed at 5 minutes. Other values apply to new OTP requests.',
    'SMS (OTP delivery)': 'Choose provider below. Only fields for that provider are shown.',
    'HTTPS (nginx)': 'Paste PEMs, Save settings, then Apply HTTPS and restart nginx on the server.',
    'Password policy': 'Applies to self-service reset and admin password change (AD may add more rules).',
  };

  function fieldClass(f) {
    const full =
      f.type === 'textarea' ||
      /^ad\.(url|baseDn|bindDn|caPem|blockedDnParts)$/.test(f.path) ||
      f.path === 'ad.bindPassword' ||
      /^sms\.(bridgeAuthUrl|bridgeSendUrl|httpUrl)/.test(f.path) ||
      f.path === 'branding.logoUrl';
    return 'settings-field' + (full ? ' settings-field--full' : '');
  }

  function renderBrandingPreview() {
    const url = model?.publicLogoUrl || '/logo.svg';
    const prev = $('logoPreview');
    if (prev) prev.src = url;
    if (typeof applySiteBranding === 'function') applySiteBranding(url);
  }

  async function loadSettings() {
    try {
      model = await api('GET', '/settings');
      renderSettings();
      renderTlsStatus();
      renderBrandingPreview();
    } catch (x) { if (x.status === 401) expired(); else say('settingsMsg', x.message); }
  }

  function renderSettings() {
    const form = $('settingsForm'); form.replaceChildren();
    const groups = {};
    const groupOrder = [];
    model.fields.forEach(f => {
      if (!groups[f.group]) groupOrder.push(f.group);
      (groups[f.group] ||= []).push(f);
    });
    const buildField = f => {
        let input;
        if (f.type === 'select') {
          input = el('select'); f.options.forEach(o => input.append(el('option', { value: o, textContent: o })));
        } else if (f.type === 'textarea') {
          input = el('textarea', { spellcheck: false });
          if (f.path.startsWith('tls.')) input.rows = 6;
          if (f.path === 'ad.caPem') input.rows = 5;
        }
        else input = el('input', { type: f.type === 'password' ? 'password' : f.type === 'int' ? 'number' : 'text' });
        input.id = 'f_' + f.path.replace(/\./g, '_');
        input.dataset.path = f.path;
        if (f.type === 'int') {
          input.min = f.min;
          input.max = f.max;
          input.step = '1';
          input.inputMode = 'numeric';
        }
        if (f.ph) input.placeholder = f.ph;
        const raw = model.values[f.path];
        if (f.secret) {
          input.autocomplete = 'new-password';
          input.placeholder = model.secretsSet[f.path] ? '•••••••• (saved — leave blank to keep)' : 'Not set';
        } else if (f.type === 'int') {
          const n = raw !== undefined && raw !== null && raw !== '' ? raw : f.def;
          input.value = n !== undefined && n !== null ? String(n) : '';
        } else if (f.type === 'select') {
          input.value = raw ?? f.def ?? '';
        } else {
          input.value = raw ?? f.def ?? '';
        }
        const wrap = el('div', { className: fieldClass(f) });
        if (f.path.startsWith('sms.bridge')) wrap.dataset.providerScope = 'bridge';
        else if (f.path.startsWith('sms.twilio')) wrap.dataset.providerScope = 'twilio';
        else if (f.path.startsWith('sms.http')) wrap.dataset.providerScope = 'http';
        wrap.append(el('label', { htmlFor: input.id, textContent: f.label }), input);
        if (f.help) wrap.append(el('div', { className: 'help', textContent: f.help }));
        return wrap;
    };

    for (const name of groupOrder) {
      if (name === 'Branding') {
        const logoUrl = groups[name].find(f => f.path === 'branding.logoUrl');
        const slot = $('brandingUrlSlot');
        if (slot && logoUrl) {
          slot.replaceChildren(buildField(logoUrl));
        }
        continue;
      }
      const fields = groups[name];
      const grid = el('div', { className: 'settings-grid' });
      fields.forEach(f => grid.append(buildField(f)));
      const section = el('section', { className: 'settings-section' });
      section.append(el('h3', { className: 'settings-section-title', textContent: name }));
      if (SECTION_INTROS[name]) {
        section.append(el('p', { className: 'settings-section-intro', textContent: SECTION_INTROS[name] }));
      }
      section.append(grid);
      form.append(section);
    }
    wireProviderFieldVisibility();
  }

  function wireProviderFieldVisibility() {
    const sel = document.querySelector('#settingsForm [data-path="sms.provider"]');
    const sync = () => {
      const p = sel?.value || 'console';
      document.querySelectorAll('#settingsForm .settings-field[data-provider-scope]').forEach(w => {
        w.hidden = w.dataset.providerScope !== p;
      });
    };
    if (sel) sel.onchange = sync;
    sync();
  }

  const logoMsg = (t, ok) => {
    const n = $('logoUploadMsg');
    if (!n) return;
    n.textContent = t || '';
    n.className = t ? `admin-field-msg ${ok ? 'ok' : 'err'}` : 'admin-field-msg';
  };

  $('logoFile')?.addEventListener('change', async e => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > 512 * 1024) return logoMsg('File must be 512 KB or smaller.', false);
    const reader = new FileReader();
    reader.onload = async () => {
      try {
        const data = String(reader.result).split(',')[1];
        const d = await api('POST', '/branding/logo', { data, filename: file.name });
        model.publicLogoUrl = d.publicLogoUrl;
        model.brandingStatus = d.brandingStatus;
        logoMsg(d.message, true);
        renderBrandingPreview();
        renderSettings();
      } catch (x) {
        if (x.status === 401) expired();
        else logoMsg(x.message, false);
      }
    };
    reader.onerror = () => logoMsg('Could not read file.', false);
    reader.readAsDataURL(file);
  });

  $('logoClear')?.addEventListener('click', async () => {
    try {
      const d = await api('DELETE', '/branding/logo');
      model.publicLogoUrl = d.publicLogoUrl;
      model.brandingStatus = d.brandingStatus;
      logoMsg(d.message, true);
      renderBrandingPreview();
    } catch (x) {
      if (x.status === 401) expired();
      else logoMsg(x.message, false);
    }
  });

  function collect() {
    const values = {};
    document.querySelectorAll('#settingsForm [data-path], #brandingUrlSlot [data-path]').forEach(i => { values[i.dataset.path] = i.value; });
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
    renderBrandingPreview();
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
    say('settingsMsg', 'Testing AD…', true);
    say('settingsMsg', (await api('POST', '/test-ad', {})).message, true);
  });
  $('testSms').onclick = e => guarded(e.target, 'settingsMsg', async () => {
    say('settingsMsg', (await api('POST', '/test-sms', { number: $('testNum').value.trim() })).message, true);
  });

  $('pwForm').onsubmit = async e => {
    e.preventDefault();
    const problem = PasswordPolicyUI.validate($('np').value, $('np2').value, $('whoami').textContent, adminPasswordPolicy);
    if (problem) return say('pwMsg', problem);
    try {
      await api('POST', '/password', { currentPassword: $('cp').value, newPassword: $('np').value });
      e.target.reset(); say('pwMsg', 'Password changed. Other sessions were signed out.', true);
    } catch (x) { if (x.status === 401) expired(); else say('pwMsg', x.message); }
  };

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
      if (event === 'otp_request_rejected') return o.note || o.reason || raw;
      if (PASSWORD_EVENTS.has(event) || o.passwordChanged !== undefined) {
        const parts = [];
        if (o.note) parts.push(o.note);
        if (o.accountUnlocked === true) parts.push('accountUnlocked: yes');
        if (o.accountUnlocked === false && o.unlockFailedReason) parts.push(`accountUnlocked: no (${o.unlockFailedReason})`);
        if (o.failedReason) parts.push(`failedReason: ${o.failedReason}`);
        if (o.error && !o.failedReason) parts.push(`error: ${o.error}`);
        return parts.join(' · ') || raw;
      }
      if (event === 'settings_changed' && Array.isArray(o.fields)) {
        return `Changed: ${o.fields.map(String).join(', ')}`;
      }
      const skip = new Set(['otp', 'passwordChanged']);
      const lines = Object.entries(o)
        .filter(([k, v]) => !skip.has(k) && v !== '' && v != null)
        .map(([k, v]) => {
          if (Array.isArray(v)) return `${k}: ${v.map(String).join(', ')}`;
          if (typeof v === 'object') return `${k}: ${JSON.stringify(v)}`;
          return `${k}: ${v}`;
        });
      return lines.join(' · ') || raw;
    } catch {
      return raw;
    }
  }

  function auditOtp(raw) {
    if (!raw) return '';
    try { return JSON.parse(raw).otp || ''; } catch { return ''; }
  }

  function eventBadgeClass(event) {
    if (/success|otp_sent|test_otp_sent|otp_verified|admin_login$/.test(event) && !/failed|rejected/.test(event)) return 'badge-ok';
    if (/failed|rejected|error/.test(event)) return 'badge-err';
    if (/settings|https|tls/.test(event)) return 'badge-warn';
    return 'badge-neutral';
  }

  function td(text, className) {
    const cell = el('td', { textContent: text || '' });
    if (className) cell.className = className;
    return cell;
  }

  function fmtAuditTime(ts) {
    try {
      return new Date(ts).toLocaleString(undefined, {
        month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
      });
    } catch {
      return String(ts);
    }
  }

  function tdDetails(summary, raw) {
    const cell = el('td', { className: 'col-details' });
    const summaryText = summary || '';
    const span = el('span', { className: 'details-text', textContent: summaryText, title: summaryText });
    cell.append(span);
    const moreBtn = el('button', {
      type: 'button',
      className: 'details-more-toggle',
      textContent: 'More',
      title: 'Show full details text',
      hidden: !summaryText || summaryText.length < 100,
    });
    moreBtn.onclick = () => {
      const expanded = cell.classList.toggle('is-expanded');
      moreBtn.textContent = expanded ? 'Less' : 'More';
      moreBtn.hidden = false;
    };
    cell.append(moreBtn);
    if (raw) {
      const rawBtn = el('button', {
        type: 'button',
        className: 'details-raw-toggle',
        textContent: 'JSON',
        title: 'Show full stored JSON',
        'aria-expanded': 'false',
      });
      const pre = el('pre', { className: 'details-raw hidden', textContent: prettyJson(raw) });
      rawBtn.onclick = () => {
        const hidden = pre.classList.toggle('hidden');
        rawBtn.textContent = hidden ? 'JSON' : 'Hide';
        rawBtn.setAttribute('aria-expanded', hidden ? 'false' : 'true');
        if (!hidden) cell.classList.add('is-expanded');
      };
      cell.append(rawBtn, pre);
    }
    return cell;
  }

  function prettyJson(raw) {
    try {
      return JSON.stringify(JSON.parse(raw), null, 2);
    } catch {
      return raw;
    }
  }

  function auditDetailsSummary(event, raw) {
    return formatAuditDetails(event, raw);
  }

  function updateAuditStats(rows) {
    const set = (id, v) => { const n = $(id); if (n) n.textContent = String(v); };
    set('auditStatRows', rows.length);
    set('auditStatOtp', rows.filter(r => /otp_sent|test_otp_sent/.test(r.event)).length);
    set('auditStatFail', rows.filter(r => /failed|rejected|error/.test(r.event)).length);
    set('auditStatReset', rows.filter(r => r.event === 'password_reset_success').length);
  }

  async function loadAudit() {
    const table = $('auditTable');
    table.replaceChildren();
    const q = $('auditSearch').value.trim();
    const url = '/audit?limit=200' + (q ? '&q=' + encodeURIComponent(q) : '');
    try {
      const { rows } = await api('GET', url);
      updateAuditStats(rows);
      const headers = ['Time', 'Event', 'User', 'Login / email', 'OTP', 'Pwd', 'IP', 'Details'];
      table.className = 'audit-table audit-table--compact';
      const thead = el('thead');
      thead.append(el('tr', {}, ...headers.map(h => el('th', { textContent: h }))));
      const tbody = el('tbody');
      rows.forEach(r => {
        const pwd = auditPasswordChanged(r.event, r.details);
        const pwdCls = pwd === 'Yes' ? 'col-pwd col-pwd-yes' : pwd === 'No' ? 'col-pwd col-pwd-no' : 'col-pwd';
        const timeFull = new Date(r.ts).toLocaleString();
        tbody.append(el('tr', {},
          (() => {
            const c = el('td', { className: 'col-time', title: timeFull });
            c.textContent = fmtAuditTime(r.ts);
            return c;
          })(),
          (() => {
            const c = el('td', { className: 'col-event' });
            c.append(el('span', { className: `badge ${eventBadgeClass(r.event)}`, textContent: r.event, title: r.event }));
            return c;
          })(),
          td(r.username, 'col-user'),
          td(r.login_id, 'col-login'),
          td(auditOtp(r.details), 'col-otp'),
          td(pwd, pwdCls),
          td(r.ip, 'col-ip'),
          tdDetails(auditDetailsSummary(r.event, r.details), r.details),
        ));
      });
      table.append(thead, tbody);
      const desc = document.querySelector('#tAudit .audit-panel-head .admin-card-desc');
      if (desc) {
        desc.textContent = rows.length
          ? `${rows.length} row${rows.length === 1 ? '' : 's'} loaded · scroll the table for more · search matches email, login, username, or OTP`
          : 'No rows · search matches email, login, username, or OTP';
      }
      const wrap = document.querySelector('#tAudit .tablewrap');
      if (wrap) requestAnimationFrame(() => { wrap.scrollTop = 0; });
      if (!rows.length) {
        tbody.append(el('tr', {}, el('td', { colSpan: 8, textContent: 'No events match your search.', className: 'audit-empty' })));
      }
    } catch (x) {
      updateAuditStats([]);
      if (x.status === 401) expired();
      else {
        const tbody = el('tbody');
        tbody.append(el('tr', {}, el('td', { colSpan: 8, textContent: x.message, className: 'audit-empty err' })));
        table.append(tbody);
      }
    }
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