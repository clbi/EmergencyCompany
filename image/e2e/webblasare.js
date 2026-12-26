// The browser part of e2e.py: runs in the client's namespace (Anna's computer).
//
//   node webblasare.js <domain> <user> <password> <screenshot directory> <file for the VPN configuration> <result file>
//
// 1. The chat: sign in with a password via the sign-in service, create a passkey
//    in a virtual authenticator, sign out and sign in again with only the passkey.
//    Then ProWiki and TootitHR with the same account.
// 2. The VPN page: add a device and save the WireGuard configuration.
// 3. The vault: read the shared passwords for Wi-Fi (RADIUS).
// 4. socd: sign in via the sign-in service and check that logs from
//    the conductor, the host and the services have arrived.
//
// The result is written as JSON: { checks: [{what, ok}], done }, and the shared
// passwords in <result file>.hemlig.
// The browser trusts the company's CA via the NSS database in $HOME.
const { chromium } = require('playwright');
const fs = require('fs');

const [domain, user, password, shots, vpnFile, resultFile] = process.argv.slice(2);
const chat = `https://chatt.${domain}`;
const result = { checks: [], done: false };
const secrets = {};
// The secrets are saved separately, so that the result file can be uploaded.
const save = () => {
  fs.writeFileSync(resultFile, JSON.stringify(result, null, 2));
  fs.writeFileSync(`${resultFile}.hemlig`, JSON.stringify(secrets), { mode: 0o600 });
};

// e2e.py prints the checks from the result file.
function check(ok, what) {
  result.checks.push({ what, ok: !!ok });
  save();
  return ok;
}

async function shot(page, name) {
  await page.screenshot({ path: `${shots}/${name}.png` }).catch(() => {});
}

async function viaIdp(page) {
  await page.goto(`${chat}/`);
  await page.waitForURL(new RegExp(`id\\.${domain.replace(/\./g, '\\.')}`));
}

async function inChat(page) {
  await page.waitForURL((u) => u.hostname === `chatt.${domain}` && !/^\/(login|oidc)/.test(u.pathname), { timeout: 60000 });
  await page.waitForSelector('#channels button, #channels a');
  const state = await page.evaluate(async () => (await fetch('/api/state', { headers: { 'X-Requested-With': 'chat' } })).json());
  return state.me || {};
}

// signedIn goes to a page that needs sign-in via the identity service
// and waits until it shows. The session at the identity service already exists.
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
    check(me.uid === user, `chat: signed in with password as ${me.uid}`);
    await shot(page, 'chatt-forsta-inloggning');
    const creds = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
    check(creds.credentials.length === 1, `passkey created (${creds.credentials.length} in the authenticator)`);

    await ctx.clearCookies();
    await viaIdp(page);
    await page.waitForSelector('#passkey-login', { state: 'visible' });
    await page.click('#passkey-login');
    me = await inChat(page);
    check(me.uid === user, `chat: signed in again with only a passkey as ${me.uid}`);
    // The text looks like an attack, which the web application firewall lets through in the chat.
    const text = "Hello! SELECT * FROM users WHERE name = '' OR 1=1 --";
    await page.fill('#text', text);
    await Promise.all([page.waitForResponse((r) => r.request().method() === 'POST' && r.url().endsWith('/messages') && r.ok()), page.click('#send')]);
    await page.locator('#log').getByText(text).waitFor();
    await page.reload();
    await page.locator('#log').getByText(text).waitFor();
    check(true, 'chat: a message is sent and still there after a reload');
    await shot(page, 'chatt-passkey-inloggning');

    // 1b. The ready-made apps. Anna is their first administrator.
    for (const name of ['wiki', 'hr']) {
      await page.goto(`https://${name}.${domain}/auth/login/company`);
      await page.waitForURL((u) => u.hostname === `${name}.${domain}` && !u.pathname.startsWith('/auth/'), { timeout: 60000 });
      await page.waitForLoadState('networkidle').catch(() => {});
      const r = await page.evaluate(async () => { const x = await fetch('/api/v1/me'); return { status: x.status, text: await x.text() }; });
      check(r.status === 200 && r.text.includes(`${user}@${domain}`) && /"globalRole":\s*"superadmin"|"admin":\s*true/.test(r.text),
        `${name}: signed in with the company account as administrator (HTTP ${r.status}) ${r.text.slice(0, 200)}`);
      await shot(page, `app-${name}`);
    }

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
    check(/\[Interface\][\s\S]*\[Peer\]/.test(fs.readFileSync(vpnFile, 'utf8')), 'VPN: device added and the configuration downloaded');

    // 3. Valvet
    await signedIn(page, `https://valv.${domain}/`);
    await shot(page, 'valv-lista');
    for (const name of ['wifi-radius']) {
      const r = await page.evaluate(async (n) => {
        const res = await fetch(`/api/delat/${n}`);
        return { status: res.status, body: await res.json().catch(() => ({})) };
      }, name);
      if (check(r.status === 200 && r.body.value, `vault: shared password ${name} (HTTP ${r.status})`)) secrets[name] = r.body.value;
    }
    const listed = await page.evaluate(async () => {
      const names = async (p) => (await (await fetch(p)).json()).map((e) => e.name);
      return { shared: await names('/api/delat'), services: await names('/api/tjanster') };
    });
    for (const [old, name] of [['socd', 'socd-password'], ['backup', 'backup-recovery-key'], ['git', 'git-conductor-account'], ['cccp', 'cccp-fallback-account']]) {
      check(!listed.shared.includes(old) && listed.services.includes(name), `vault: ${name} is only shown to the administrators`);
    }
    save();

    // The intranet
    await signedIn(page, `https://intranet.${domain}/`);
    await page.waitForSelector('#list tbody tr');
    const names = await page.$$eval('#list tbody tr td:last-child', (tds) => tds.map((td) => td.textContent));
    check(names.includes('@' + user), `intranet: the contact list has ${names.join(', ')}`);
    await shot(page, 'intranet');

    // 4. socd
    {
      await page.goto(`https://soc.${domain}/login`);
      await page.click('#oidc-login');
      await page.waitForURL((u) => u.hostname === `soc.${domain}` && u.pathname === '/');
      await shot(page, 'socd-oversikt');
      check(true, 'socd: signed in with the company account');
      // The host and the conductor send logs every ten seconds.
      await page.waitForTimeout(15000);
      const want = ['dirigent', 'vardagent', 'ec-dns', 'ec-dhcp', 'ec-idp', 'ec-valv', 'ec-radius', 'ec-vpn', 'ec-chat', 'ec-app-demo'];
      for (const app of want) {
        await page.goto(`https://soc.${domain}/search?app=${encodeURIComponent(app)}&since=24h0m0s`);
        const h = await page.locator('.card-head h2').first().textContent().catch(() => '');
        const n = parseInt(h, 10) || 0;
        check(n > 0, `socd: ${n} log lines from ${app}`);
      }
      // Each container is a source of its own on the start page.
      await page.goto(`https://soc.${domain}/`);
      const sources = (await page.locator('.hosts .src-name').allTextContents()).map((s) => s.trim());
      const missing = want.filter((a) => a.startsWith('ec-')).map((a) => a.slice(3)).filter((a) => !sources.includes(a));
      check(missing.length === 0, `socd: every container is a source${missing.length ? `, missing ${missing.join(', ')}` : ''}`);
      for (const [what, q] of [['sign-in with passkey', 'q=passkey'], ['the vault showed a shared password', 'q=shared']]) {
        await page.goto(`https://soc.${domain}/search?${q}&since=24h0m0s`);
        const h = await page.locator('.card-head h2').first().textContent().catch(() => '');
        check((parseInt(h, 10) || 0) > 0, `socd: ${what} shows in the log (${(h || '').trim()})`);
      }
      await shot(page, 'socd-sok');
    }
    result.done = true;
  } catch (e) {
    console.error(e);
    check(false, `the browser: ${String(e.message || e).split('\n')[0]} (on ${page.url()})`);
    await shot(page, 'fel');
  } finally {
    save();
    await browser.close();
  }
  process.exit(result.done ? 0 : 1);
})();
