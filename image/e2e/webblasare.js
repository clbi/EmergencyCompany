// Webbläsardelen av e2e.py: körs i klientens namnrymd (Annas dator).
//
//   node webblasare.js <domän> <användare> <lösenord> <katalog för skärmbilder> <fil för VPN-konfigurationen> <resultatfil>
//
// 1. Chatten: logga in med lösenord via inloggningstjänsten, skapa en passkey
//    i en virtuell autentiserare, logga ut och logga in igen med bara passkeyn.
// 2. VPN-sidan: lägg till en enhet och spara WireGuard-konfigurationen.
// 3. Valvet: läs de delade lösenorden för Wi-Fi (RADIUS) och socd.
// 4. socd: logga in med lösenordet ur valvet och kontrollera att loggar från
//    dirigenten, värden och tjänsterna har kommit fram.
//
// Resultatet skrivs som JSON: { checks: [{what, ok}], done }, och de delade
// lösenorden i <resultatfil>.hemlig.
// Webbläsaren litar på företagets CA via NSS-databasen i $HOME.
const { chromium } = require('playwright');
const fs = require('fs');

const [domain, user, password, shots, vpnFile, resultFile] = process.argv.slice(2);
const chat = `https://chatt.${domain}`;
const result = { checks: [], done: false };
const secrets = {};
// Hemligheterna sparas för sig, så att resultatfilen kan laddas upp.
const save = () => {
  fs.writeFileSync(resultFile, JSON.stringify(result, null, 2));
  fs.writeFileSync(`${resultFile}.hemlig`, JSON.stringify(secrets), { mode: 0o600 });
};

// e2e.py skriver ut kontrollerna från resultatfilen.
function check(ok, what) {
  result.checks.push({ what, ok: !!ok });
  save();
  return ok;
}

async function shot(page, name) {
  await page.screenshot({ path: `${shots}/${name}.png` }).catch(() => {});
}

async function viaIdp(page) {
  await page.goto(`${chat}/login`);
  // Första besöket visar Mattermosts "öppna i appen"-sida.
  const browserLink = page.getByText('Visa i webbläsare');
  const gitlab = page.locator('a[href*="/oauth/gitlab/login"]');
  await browserLink.or(gitlab).first().waitFor({ timeout: 60000 });
  if (await browserLink.isVisible()) await browserLink.click();
  await gitlab.first().click();
  await page.waitForURL(new RegExp(`id\\.${domain.replace(/\./g, '\\.')}`));
}

async function inChat(page) {
  await page.waitForURL((u) => u.hostname === `chatt.${domain}` && !/^\/(login|signup|oauth|error|landing)/.test(u.pathname), { timeout: 60000 });
  await page.waitForLoadState('networkidle').catch(() => {});
  return page.evaluate(async () => (await fetch('/api/v4/users/me', { headers: { 'X-Requested-With': 'XMLHttpRequest' } })).json());
}

// signedIn går till en sida som kräver inloggning via identitetstjänsten
// och väntar tills den visas. Sessionen hos identitetstjänsten finns redan.
async function signedIn(page, url) {
  await page.goto(url);
  const host = new URL(url).hostname;
  await page.waitForURL((u) => u.hostname === host && !u.pathname.startsWith('/login') && !u.pathname.startsWith('/oidc'), { timeout: 60000 });
}

(async () => {
  save();
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ acceptDownloads: true, viewport: { width: 1100, height: 720 }, locale: 'sv-SE' });
  ctx.setDefaultTimeout(60000);
  const page = await ctx.newPage();
  try {
    const cdp = await ctx.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
    });

    // 1. Chatten
    await viaIdp(page);
    await page.fill('input[name=username]', user);
    await page.fill('input[name=password]', password);
    await page.click('form button[type=submit]');
    await page.waitForSelector('#passkey-register');
    await shot(page, 'idp-skapa-passkey');
    await page.click('#passkey-register');
    let me = await inChat(page);
    check(me.username === user, `chatten: inloggad med lösenord som ${me.username}`);
    await shot(page, 'chatt-forsta-inloggning');
    const creds = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
    check(creds.credentials.length === 1, `passkey skapad (${creds.credentials.length} i autentiseraren)`);

    await ctx.clearCookies();
    await viaIdp(page);
    await page.waitForSelector('#passkey-login', { state: 'visible' });
    await page.click('#passkey-login');
    me = await inChat(page);
    check(me.username === user, `chatten: inloggad igen med bara passkey som ${me.username}`);
    await shot(page, 'chatt-passkey-inloggning');

    // 2. VPN
    await signedIn(page, `https://vpn.${domain}/`);
    await page.waitForSelector('#add');
    await page.fill('#name', 'Annas laptop');
    await page.click('#add button[type=submit]');
    await page.waitForSelector('#new[open]');
    await shot(page, 'vpn-ny-enhet');
    const [download] = await Promise.all([page.waitForEvent('download'), page.click('#download')]);
    await download.saveAs(vpnFile);
    fs.chmodSync(vpnFile, 0o600);
    check(/\[Interface\][\s\S]*\[Peer\]/.test(fs.readFileSync(vpnFile, 'utf8')), 'VPN: enhet tillagd och konfigurationen hämtad');

    // 3. Valvet
    await signedIn(page, `https://valv.${domain}/`);
    await shot(page, 'valv-lista');
    for (const name of ['wifi-radius', 'socd']) {
      const r = await page.evaluate(async (n) => {
        const res = await fetch(`/api/delat/${n}`);
        return { status: res.status, body: await res.json().catch(() => ({})) };
      }, name);
      if (check(r.status === 200 && r.body.value, `valvet: delat lösenord ${name} (HTTP ${r.status})`)) secrets[name] = r.body.value;
    }
    save();

    // 4. socd
    if (secrets.socd) {
      await page.goto(`https://soc.${domain}/login`);
      await page.fill('#pw', secrets.socd);
      await page.click('form[action="/login"] button');
      await page.waitForURL((u) => !u.pathname.startsWith('/login'));
      await shot(page, 'socd-oversikt');
      check(true, 'socd: inloggad med lösenordet ur valvet');
      // Värden och dirigenten skickar loggar var tionde sekund.
      await page.waitForTimeout(15000);
      const want = ['dirigent', 'vardagent', 'ec-dns', 'ec-dhcp', 'ec-idp', 'ec-valv', 'ec-radius', 'ec-vpn', 'ec-mattermost', 'ec-mattermost-db'];
      for (const app of want) {
        await page.goto(`https://soc.${domain}/search?app=${encodeURIComponent(app)}&since=24h0m0s`);
        const h = await page.locator('.card-head h2').first().textContent().catch(() => '');
        const n = parseInt(h, 10) || 0;
        check(n > 0, `socd: ${n} loggrader från ${app}`);
      }
      for (const [what, q] of [['inloggning med passkey', 'q=passkey'], ['valvet visade delat lösenord', 'q=delat']]) {
        await page.goto(`https://soc.${domain}/search?${q}&since=24h0m0s`);
        const h = await page.locator('.card-head h2').first().textContent().catch(() => '');
        check((parseInt(h, 10) || 0) > 0, `socd: ${what} syns i loggen (${(h || '').trim()})`);
      }
      await shot(page, 'socd-sok');
    }
    result.done = true;
  } catch (e) {
    console.error(e);
    check(false, `webbläsaren: ${String(e.message || e).split('\n')[0]} (på ${page.url()})`);
    await shot(page, 'fel');
  } finally {
    save();
    await browser.close();
  }
  process.exit(result.done ? 0 : 1);
})();
