(() => {
  window.applySiteBranding = async function applySiteBranding(url) {
    let logoUrl = url;
    if (!logoUrl) {
      try {
        const r = await fetch('/api/branding', { credentials: 'same-origin' });
        const d = await r.json();
        logoUrl = d.logoUrl || '/logo.svg';
      } catch {
        logoUrl = '/logo.svg';
      }
    }
    document.querySelectorAll('[data-site-logo]').forEach(img => {
      img.src = logoUrl;
    });
    return logoUrl;
  };
  applySiteBranding();
})();