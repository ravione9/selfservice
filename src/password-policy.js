/** App-side rules (AD may enforce additional complexity / history). */

function getPolicy(config) {
  const minLength = Number(config.passwordMinLength) || 12;
  return {
    minLength,
    maxLength: 128,
    minClasses: 3,
    rules: [
      { id: 'length', label: `At least ${minLength} characters` },
      { id: 'classes', label: 'At least 3 of: lowercase, uppercase, digits, symbols' },
      { id: 'username', label: 'Must not contain your username' },
      { id: 'match', label: 'Confirmation must match' },
    ],
    adNote:
      'Your organization\'s Active Directory policy may also require password history, minimum age, or other rules. If reset fails, try a different password.',
  };
}

function classCount(pw) {
  let n = 0;
  if (/[a-z]/.test(pw)) n++;
  if (/[A-Z]/.test(pw)) n++;
  if (/\d/.test(pw)) n++;
  if (/[^A-Za-z0-9]/.test(pw)) n++;
  return n;
}

function checkPassword(pw, { minLength, sam } = {}) {
  if (typeof pw !== 'string') return 'Invalid password.';
  const min = minLength || 12;
  if (pw.length < min) return `Password must be at least ${min} characters.`;
  if (pw.length > 128) return 'Password is too long.';
  if (classCount(pw) < 3) return 'Use at least 3 of: lowercase, uppercase, digits, symbols.';
  if (sam && pw.toLowerCase().includes(String(sam).toLowerCase())) return 'Password must not contain your username.';
  return null;
}

function ruleStatus(pw, confirm, sam, policy) {
  const min = policy?.minLength || 12;
  return {
    length: typeof pw === 'string' && pw.length >= min && pw.length <= 128,
    classes: typeof pw === 'string' && classCount(pw) >= (policy?.minClasses || 3),
    username: !sam || !pw || !pw.toLowerCase().includes(String(sam).toLowerCase()),
    match: pw && confirm && pw === confirm,
  };
}

module.exports = { getPolicy, checkPassword, ruleStatus, classCount };