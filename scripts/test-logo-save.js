#!/usr/bin/env node
require('dotenv').config();
(async () => {
  const db = require('../src/db');
  await db.init();
  const settings = require('../src/config');
  await settings.load();
  const logoStore = require('../src/logo-store');
  const buf = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"></svg>');
  await settings.save({
    'branding.logoData': buf.toString('base64'),
    'branding.logoMime': 'image/svg+xml',
    'branding.logoUrl': '',
  });
  const url = await logoStore.publicLogoUrl(settings.config);
  console.log('PASS logo url:', url);
  process.exit(0);
})().catch((e) => {
  console.error('FAIL', e.message);
  process.exit(1);
});