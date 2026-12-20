// Webbläsardelen av demo-fas3.py: körs i klientens namnrymd.
//
//   node demo-fas3-webblasare.js <användare> <lösenord> <katalog för skärmbilder> <fil för VPN-konfigurationen> [socd-lösenord]
//
// Öppnar chatten, loggar in med lösenord via inloggningstjänsten, skapar en
// passkey i en virtuell autentiserare och loggar sedan in igen med bara
// passkeyn. Till sist lägger användaren till en enhet på VPN-sidan, som
// släpper in via samma inloggning, och konfigurationen sparas. Webbläsaren litar på företagets CA via NSS-databasen i $HOME.
const { chromium } = require('playwright');

const fs = require('fs');

const [user, password, shots, vpnFile, socdPassword] = process.argv.slice(2);
const chat = 'https://chatt.exempel.se';

async function shot(page, name) {
  await page.screenshot({ path: `${shots}/${name}.png` });
  console.log(`   skärmbild ${name}.png`);
}

async function viaIdp(page) {
  await page.goto(`${chat}/login`);
  // Första besöket visar Mattermosts "öppna i appen"-sida.
  const browserLink = page.getByText('Visa i webbläsare');
  const gitlab = page.locator('a[href*="/oauth/gitlab/login"]');
  await browserLink.or(gitlab).first().waitFor();
  if (await browserLink.isVisible()) await browserLink.click();
  await gitlab.first().click();
  await page.waitForURL(/id\.exempel\.se/);
}

async function inChat(page) {
  await page.waitForURL((u) => u.hostname === 'chatt.exempel.se' && !/^\/(login|signup|oauth|error|landing)/.test(u.pathname), { timeout: 60000 });
  await page.waitForLoadState('networkidle').catch(() => {});
  const me = await page.evaluate(async () => (await fetch('/api/v4/users/me', { headers: { 'X-Requested-With': 'XMLHttpRequest' } })).json());
  if (me.username !== user) throw new Error(`inte inloggad i chatten: ${page.url()} ${JSON.stringify(me)}`);
  return me;
}

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ acceptDownloads: true, viewport: { width: 1100, height: 720 }, deviceScaleFactor: 2, locale: 'sv-SE' });
  const page = await ctx.newPage();
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });

  console.log('   öppnar chatten och väljer att logga in via företagets inloggning');
  await viaIdp(page);
  await page.fill('input[name=username]', user);
  await page.fill('input[name=password]', password);
  await shot(page, 'idp-losenord');
  await page.click('form button[type=submit]');
  await page.waitForSelector('#passkey-register');
  await shot(page, 'idp-skapa-passkey');
  await page.click('#passkey-register');
  let me = await inChat(page);
  console.log(`   inloggad i chatten som ${me.username} (${me.email}), auth_service=${me.auth_service}, roller ${me.roles}`);
  await shot(page, 'chatt-forsta-inloggning');
  const creds = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  console.log(`   passkeys i autentiseraren: ${creds.credentials.length}`);
  if (creds.credentials.length !== 1) throw new Error('ingen passkey skapades');

  console.log('   loggar ut (rensar alla kakor) och loggar in igen med bara passkeyn');
  await ctx.clearCookies();
  await viaIdp(page);
  await page.waitForSelector('#passkey-login', { state: 'visible' });
  await shot(page, 'idp-passkey');
  await page.click('#passkey-login');
  me = await inChat(page);
  console.log(`   inloggad igen som ${me.username} utan lösenord`);
  await shot(page, 'chatt-passkey-inloggning');

  console.log('   öppnar VPN-sidan, som släpper in med samma inloggning');
  await page.goto('https://vpn.exempel.se/');
  await page.waitForSelector('#add');
  await page.fill('#name', 'Annas laptop');
  await page.click('#add button[type=submit]');
  await page.waitForSelector('#new[open]');
  await page.waitForTimeout(500);
  await shot(page, 'vpn-ny-enhet');
  const [download] = await Promise.all([page.waitForEvent('download'), page.click('#download')]);
  await download.saveAs(vpnFile);
  fs.chmodSync(vpnFile, 0o600);
  console.log(`   VPN-konfigurationen hämtad som ${download.suggestedFilename()}`);

  if (socdPassword) {
    console.log('   loggar in i socd med lösenordet från valvet');
    await page.goto('https://soc.exempel.se/login');
    await page.fill('#pw', socdPassword);
    await page.click('form[action="/login"] button');
    await page.waitForURL((u) => !u.pathname.startsWith('/login'));
    await page.waitForTimeout(1000);
    await shot(page, 'socd-oversikt');
    await page.goto('https://soc.exempel.se/search?q=passkey&since=1h');
    await shot(page, 'socd-sok');
  }
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
