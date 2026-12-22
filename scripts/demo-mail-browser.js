// The browser part of demo-mail.py: runs in the client's namespace.
//
//   node demo-mail-browser.js <user> <password> <screenshot directory>
//
// Opens the webmail, signs in through the company's sign-in with a passkey,
// reads the customer's email and answers it.
const { chromium } = require('playwright');

const [user, password, shots] = process.argv.slice(2);
const mail = 'https://mail.exempel.se';

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1200, height: 720 }, deviceScaleFactor: 2, locale: 'en-GB' });
  const page = await ctx.newPage();
  page.setDefaultTimeout(30000);
  const shot = async (name) => { await page.screenshot({ path: `${shots}/${name}.png` }); console.log(`   screenshot ${name}.png`); };
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });

  await page.goto(mail);
  await page.waitForURL(/id\.exempel\.se/);
  await page.fill('input[name=username]', user);
  await page.fill('input[name=password]', password);
  await page.click('form button[type=submit]');
  await page.click('#passkey-register');
  await page.waitForURL((u) => u.hostname === 'mail.exempel.se');
  const message = page.locator('#messagelist tbody tr', { hasText: 'Can you deliver on Monday?' });
  await message.waitFor();
  console.log('   signed in with a passkey; the email is in the inbox');
  await message.click();
  await page.frameLocator('#messagecontframe').getByText('Are you up and running again?').waitFor();
  await page.waitForTimeout(500);
  await shot('webmail-inbox');

  await page.goto(`${mail}/?_task=mail&_action=compose`);
  await page.locator('#compose_to input, .recipient-input input').first().fill('customer@example.net');
  await page.keyboard.press('Enter');
  await page.fill('#compose-subject', 'Re: Can you deliver on Monday?');
  await page.fill('#composebody', 'Hello Carla,\n\nYes, we are up again and deliver on Monday.\n\nAnna');
  await page.waitForTimeout(300);
  await shot('webmail-compose');
  await page.click('button.send, a.send');
  await page.waitForURL((u) => !/_action=compose/.test(u.search));

  // The shared mailbox of the group, and signing out.
  await page.goto(`${mail}/?_task=mail&_mbox=${encodeURIComponent('Shared Folders/orders@exempel.se/INBOX')}`);
  await message.waitFor();
  console.log('   the group\'s mailbox has its email too');
  await page.goto(`${mail}/?_task=logout`);
  await page.getByText('You are signed out').waitFor();
  await ctx.clearCookies();
  await page.goto(mail);
  await page.click('#passkey-login');
  await message.waitFor();
  console.log('   signed in again with only the passkey');
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
