(() => {
  const DEFAULT_LOGO = '/logo.svg';

  function isCustomLogo(url) {
    if (!url) return false;
    return url.startsWith('http') || url.includes('/branding/logo');
  }

  function defaultLogoFor(img) {
    if (img.dataset.siteLogoLight) return '/logo-light.svg';
    return DEFAULT_LOGO;
  }

  window.applySiteBranding = async function applySiteBranding(url) {
    let logoUrl = url;
    if (!logoUrl) {
      try {
        const r = await fetch('/api/branding', { credentials: 'same-origin' });
        const d = await r.json();
        logoUrl = d.logoUrl || DEFAULT_LOGO;
      } catch {
        logoUrl = DEFAULT_LOGO;
      }
    }
    const custom = isCustomLogo(logoUrl);
    document.querySelectorAll('[data-site-logo]').forEach(img => {
      img.src = custom ? logoUrl : defaultLogoFor(img);
      const side = img.classList.contains('admin-sidebar-logo');
      img.classList.toggle('admin-sidebar-logo--custom', side && custom);
    });
    return logoUrl;
  };
  applySiteBranding();
})();