/** Shared password policy UI (public reset + admin). */
(() => {
  const classCount = pw => {
    let n = 0;
    if (/[a-z]/.test(pw)) n++;
    if (/[A-Z]/.test(pw)) n++;
    if (/\d/.test(pw)) n++;
    if (/[^A-Za-z0-9]/.test(pw)) n++;
    return n;
  };

  window.PasswordPolicyUI = {
    async fetchPolicy() {
      const r = await fetch('/api/password/policy', { credentials: 'same-origin' });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.error || 'Could not load password policy.');
      return d;
    },

    renderList(listEl, policy) {
      if (!listEl || !policy?.rules) return;
      listEl.replaceChildren();
      policy.rules.forEach(rule => {
        const li = document.createElement('li');
        li.dataset.rule = rule.id;
        li.textContent = rule.label;
        listEl.append(li);
      });
    },

    updateList(listEl, pw, confirm, sam, policy) {
      if (!listEl) return false;
      const min = policy?.minLength || 12;
      const status = {
        length: typeof pw === 'string' && pw.length >= min && pw.length <= 128,
        classes: typeof pw === 'string' && classCount(pw) >= (policy?.minClasses || 3),
        username: !sam || !pw || !pw.toLowerCase().includes(String(sam).toLowerCase()),
        match: !!pw && !!confirm && pw === confirm,
      };
      let all = true;
      listEl.querySelectorAll('li').forEach(li => {
        const ok = status[li.dataset.rule];
        if (li.dataset.rule && status[li.dataset.rule] === false) all = false;
        li.classList.toggle('met', !!ok);
        li.classList.toggle('unmet', !ok && (pw || confirm));
      });
      if (!pw && !confirm) {
        listEl.querySelectorAll('li').forEach(li => li.classList.remove('unmet'));
        return false;
      }
      return all && !!pw;
    },

    validate(pw, confirm, sam, policy) {
      const min = policy?.minLength || 12;
      if (!pw) return 'Enter a new password.';
      if (pw.length < min) return `Password must be at least ${min} characters.`;
      if (pw.length > 128) return 'Password is too long.';
      if (classCount(pw) < (policy?.minClasses || 3)) {
        return 'Use at least 3 of: lowercase, uppercase, digits, symbols.';
      }
      if (sam && pw.toLowerCase().includes(String(sam).toLowerCase())) {
        return 'Password must not contain your username.';
      }
      if (pw !== confirm) return 'Passwords do not match.';
      return null;
    },

    wire({ policy, listEl, pwInput, confirmInput, samAccount, submitBtn }) {
      const refresh = () => {
        const pw = pwInput?.value || '';
        const confirm = confirmInput?.value || '';
        const ok = this.updateList(listEl, pw, confirm, samAccount?.(), policy);
        if (submitBtn) submitBtn.disabled = !!(pw || confirm) && !ok;
      };
      pwInput?.addEventListener('input', refresh);
      confirmInput?.addEventListener('input', refresh);
      refresh();
      return refresh;
    },
  };
})();