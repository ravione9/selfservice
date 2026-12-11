(() => {
  const $ = id => document.getElementById(id);
  let requestId, resetToken, passwordPolicy, accountHint = '';

  const STEP_COPY = {
    1: { title: 'Step 1 — Send OTP', desc: 'Use your AD username or email address on file.' },
    2: { title: 'Step 2 — Verify OTP', desc: 'Enter the code we sent to your registered mobile.' },
    3: { title: 'Step 3 — New password', desc: 'Meet the requirements below, then save your new password.' },
  };

  const show = n => {
    document.querySelectorAll('.step').forEach(s => s.classList.remove('active'));
    $('s' + n).classList.add('active');
    document.querySelectorAll('#stepProgress li').forEach(li => {
      const step = Number(li.dataset.step);
      li.classList.toggle('active', step === n);
      li.classList.toggle('done', step < n);
    });
    const copy = STEP_COPY[n];
    if (copy) {
      $('resetStepTitle').textContent = copy.title;
      $('resetStepDesc').textContent = copy.desc;
    }
    if (n === 3 && passwordPolicy) PasswordPolicyUI.wire({
      policy: passwordPolicy,
      listEl: $('policyList'),
      pwInput: $('p1'),
      confirmInput: $('p2'),
      samAccount: () => accountHint,
      submitBtn: $('resetPwBtn'),
    });
  };

  const say = (t, ok) => { $('msg').textContent = t; $('msg').className = ok ? 'ok' : 'err'; };

  async function post(url, body, form) {
    const btn = form.querySelector('button[type="submit"], button.primary'); btn.disabled = true;
    try {
      const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.error || 'Something went wrong.');
      return d;
    } finally { btn.disabled = false; }
  }

  function deriveSamFromLogin(login) {
    const t = String(login || '').trim();
    if (!t) return '';
    if (t.includes('@')) return t.split('@')[0];
    return t;
  }

  PasswordPolicyUI.fetchPolicy().then(p => {
    passwordPolicy = p;
    PasswordPolicyUI.renderList($('policyList'), p);
    if ($('policyAdNote')) $('policyAdNote').textContent = p.adNote || '';
  }).catch(() => {
    if ($('policyAdNote')) $('policyAdNote').textContent = 'Could not load policy. Use a long password with mixed character types.';
  });

  $('s1').onsubmit = async e => {
    e.preventDefault();
    const login = $('u').value.trim();
    accountHint = deriveSamFromLogin(login);
    try {
      const d = await post('/api/otp/request', { username: login }, e.target);
      requestId = d.requestId;
      say(d.message, true);
      show(2);
      $('o').focus();
    } catch (x) { say(x.message); }
  };

  $('s2').onsubmit = async e => {
    e.preventDefault();
    try {
      const d = await post('/api/otp/verify', { requestId, otp: $('o').value.trim() }, e.target);
      resetToken = d.resetToken;
      say('OTP verified. Choose a new password.', true);
      show(3);
      $('p1').focus();
    } catch (x) { say(x.message); }
  };

  $('s3').onsubmit = async e => {
    e.preventDefault();
    const p1 = $('p1').value;
    const p2 = $('p2').value;
    const problem = PasswordPolicyUI.validate(p1, p2, accountHint, passwordPolicy);
    if (problem) return say(problem);
    try {
      const d = await post('/api/password/reset', { resetToken, newPassword: p1 }, e.target);
      say(d.message, true);
      e.target.style.display = 'none';
      $('policyBox').hidden = true;
    } catch (x) { say(x.message); }
  };
})();