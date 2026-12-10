(() => {
  const $ = id => document.getElementById(id);
  let requestId, resetToken;
  const show = n => { document.querySelectorAll('.step').forEach(s => s.classList.remove('active')); $('s' + n).classList.add('active'); };
  const say = (t, ok) => { $('msg').textContent = t; $('msg').className = ok ? 'ok' : 'err'; };

  async function post(url, body, form) {
    const btn = form.querySelector('button'); btn.disabled = true;
    try {
      const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.error || 'Something went wrong.');
      return d;
    } finally { btn.disabled = false; }
  }

  $('s1').onsubmit = async e => { e.preventDefault();
    try { const d = await post('/api/otp/request', { username: $('u').value.trim() }, e.target);
      requestId = d.requestId; say(d.message, true); show(2); $('o').focus(); } catch (x) { say(x.message); } };
  $('s2').onsubmit = async e => { e.preventDefault();
    try { const d = await post('/api/otp/verify', { requestId, otp: $('o').value.trim() }, e.target);
      resetToken = d.resetToken; say('OTP verified. Choose a new password.', true); show(3); $('p1').focus(); } catch (x) { say(x.message); } };
  $('s3').onsubmit = async e => { e.preventDefault();
    if ($('p1').value !== $('p2').value) return say('Passwords do not match.');
    try { const d = await post('/api/password/reset', { resetToken, newPassword: $('p1').value }, e.target);
      say(d.message, true); e.target.style.display = 'none'; } catch (x) { say(x.message); } };
})();
