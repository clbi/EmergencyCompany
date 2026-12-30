// Run by TestLogKeepsPlace: node logplace.js <address of the GUI>
// Reads logs on the Computers and Apps pages while the pages redraw themselves.
const { chromium } = require('playwright');
const base = process.argv[2];

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1280, height: 700 } });
  page.setDefaultTimeout(10000);
  await page.clock.install();
  const failures = [];

  // redraw lets the page's own timer run and waits until the page has drawn itself.
  const redraw = async (api) => {
    const answer = page.waitForResponse((r) => new URL(r.url()).pathname === api);
    await page.clock.runFor(10500);
    await (await answer).finished();
    await page.waitForTimeout(300);
  };
  const place = (box) => box.evaluate((b) => ({ top: b.scrollTop, end: b.scrollHeight - b.clientHeight, page: scrollY, first: b.textContent.split('\n')[0] }));

  const check = async (name, api, box, follows) => {
    await box.getByText('line 299').waitFor();
    let p = await place(box);
    if (p.end < 500 || p.top < p.end - 8) failures.push(`${name}: does not open at its end: ${JSON.stringify(p)}`);
    await box.evaluate((b) => { b.scrollTop = 400; });
    const before = await place(box);
    for (let i = 0; i < 2; i++) await redraw(api);
    p = await place(box);
    if (JSON.stringify(p) !== JSON.stringify(before)) failures.push(`${name}: lost the place: ${JSON.stringify(before)} became ${JSON.stringify(p)}`);
    if (!follows) return;
    await box.evaluate((b) => { b.scrollTop = b.scrollHeight; });
    await redraw(api);
    p = await place(box);
    if (p.first === before.first || p.top < p.end - 8) failures.push(`${name}: does not follow the log at its end: ${JSON.stringify(p)}`);
  };

  await page.goto(base + '/datorer.html');
  await page.getByRole('button', { name: "Show the conductor's log" }).click();
  await check('conductor', '/api/datorer', page.locator('#conductor pre.log'), false);
  await page.locator('#hosts').getByRole('button', { name: 'Show log' }).click();
  await check('service', '/api/datorer', page.locator('#hosts pre.log'), true);
  await page.locator('#hosts').getByRole('button', { name: 'Hide log' }).click();
  if (await page.locator('#hosts pre.log').count()) failures.push('service: Hide log does not hide it');

  await page.goto(base + '/apps.html');
  await page.locator('#apps').getByRole('button', { name: 'Show log' }).click();
  await check('app', '/api/apps', page.locator('#apps pre.log'), true);

  await browser.close();
  if (failures.length) { console.error(failures.join('\n')); process.exit(1); }
})().catch((e) => { console.error(e); process.exit(1); });
