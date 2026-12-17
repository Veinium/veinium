// Headless browser test of the PWA against the regtest stack held up by the Go e2e test:
//
//	VNM_WEBWALLET_HOLD=<file> go test -tags integration -run TestWalletE2E ./webwallet/   (in the background)
//	node webwallet/e2e/browser.mjs <file> <screenshot dir> <puppeteer-core dir> <chrome.exe>
//
// Flows: create (12 words, quiz, password), receive (QR, funded by the held node), send (address check, review,
// broadcast, confirmation), history, settings, reveal, restore in a fresh profile, offline shell, desktop layout.
// One browser instance, closed at the end; it writes <file>.stop so the Go side shuts the node down.
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [hold, outDir, pptrDir, chromePath] = process.argv.slice(2);
if (!chromePath) { console.error('usage: browser.mjs <hold file> <out dir> <puppeteer-core dir> <chrome.exe>'); process.exit(2); }
const entry = ['lib/esm/puppeteer/puppeteer-core.js', 'lib/puppeteer/puppeteer-core.js'].map((p) => path.join(pptrDir, p)).find((p) => fs.existsSync(p));
const mod = await import(pathToFileURL(entry).href);
const puppeteer = mod.default || mod;
const base = fs.readFileSync(hold, 'utf8').trim();
fs.mkdirSync(outDir, { recursive: true });

const OTHER = 'tCEDTHevFvG9CF6SCw3c4E7yxi9Tmnvr2x'; // test-vector address (another wallet)
const MAINNET = 'VSz5Nd5ywAFwENU5m9JW3cUsb7vm9tNrh5';
const PW = 'correct horse 42!';
const problems = [];
const results = [];
const ok = (m) => { results.push(m); console.log('OK  ' + m); };

const browser = await puppeteer.launch({ executablePath: chromePath, headless: true,
  args: ['--no-first-run', '--no-default-browser-check', '--disable-extensions', '--js-flags=--max-old-space-size=512'] });

function watch(page, tag) {
  page.on('console', (m) => { if (m.type() === 'error') problems.push(`${tag} console: ${m.text()}`); });
  page.on('pageerror', (e) => problems.push(`${tag} pageerror: ${e.message}`));
  page.on('dialog', (d) => d.accept());
  page.on('requestfailed', (r) => { if (!r.url().includes('/api/') || !r.failure()?.errorText.includes('ERR_INTERNET_DISCONNECTED')) problems.push(`${tag} request failed: ${r.url()} ${r.failure()?.errorText}`); });
  page.on('request', (r) => { const u = new URL(r.url()); if (u.origin !== base && !u.protocol.startsWith('data')) problems.push(`${tag} third-party request: ${r.url()}`); });
}

const screen = (page, name, timeout = 30000) => page.waitForFunction((n) => {
  const s = document.querySelector(`[data-screen="${n}"]`); return s && !s.hidden;
}, { timeout }, name);
async function shot(page, name) {
  await new Promise((r) => setTimeout(r, 250));
  const f = path.join(outDir, name + '.png');
  await page.screenshot({ path: f, fullPage: true });
  console.log('    shot ' + f);
}
const text = (page, sel) => page.$eval(sel, (e) => e.textContent.trim());
async function overflowCheck(page, tag) {
  const bad = await page.evaluate(() => {
    const w = document.documentElement.clientWidth;
    const out = [];
    for (const e of document.querySelectorAll('body *')) {
      if (e.closest('[hidden]') || !e.getClientRects().length) continue;
      const r = e.getBoundingClientRect();
      if (r.right > w + 1 && getComputedStyle(e).position !== 'fixed') out.push(`${e.tagName}.${e.className}#${e.id} right=${Math.round(r.right)}`);
    }
    return out.slice(0, 5);
  });
  if (bad.length) problems.push(`${tag}: horizontal overflow ${bad.join(', ')}`);
}
async function waitBalance(page, min, ms = 90000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const v = parseFloat(await text(page, '#balMain'));
    if (v >= min) return v;
    await page.click('#refreshBtn');
    await new Promise((r) => setTimeout(r, 3000));
  }
  throw new Error('balance never reached ' + min + ' (sync line: ' + (await text(page, '#syncLine')) + ')');
}

let mnemonic;
try {
  // ---------------- mobile, 390 px
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  watch(page, '390');
  await page.setViewport({ width: 390, height: 844, deviceScaleFactor: 2, isMobile: true, hasTouch: true });
  await page.goto(base + '/', { waitUntil: 'load' });
  await screen(page, 'welcome');
  await overflowCheck(page, 'welcome 390');
  await shot(page, '390-01-welcome');

  await page.click('[data-screen="welcome"] [data-go="create-intro"]');
  await screen(page, 'create-intro');
  await shot(page, '390-02-create-warnings');
  for (const c of await page.$$('#introForm input[type=checkbox]')) await c.click();
  await page.click('#introForm button[type=submit]');
  await screen(page, 'create-words');
  await shot(page, '390-03-words-hidden');
  await page.click('#revealBtn');
  const words = await page.$$eval('#newWords li', (l) => l.map((e) => e.textContent));
  if (words.length !== 12) throw new Error('expected 12 words, got ' + words.length);
  mnemonic = words.join(' ');
  await shot(page, '390-04-words');
  await page.click('#wroteBtn');
  await screen(page, 'quiz');
  // a wrong answer first
  const qs = await page.$$('#quizQs .quiz-q');
  for (const q of qs) {
    const n = +(await q.$eval('p', (p) => p.textContent.replace(/\D/g, '')));
    for (const b of await q.$$('button')) {
      const w = await b.evaluate((e) => e.textContent);
      if (w !== words[n - 1]) { await b.click(); break; }
    }
  }
  await page.click('#quizForm button[type=submit]');
  if (!(await text(page, '#quizErr'))) throw new Error('wrong quiz answer accepted');
  for (const q of qs) {
    const n = +(await q.$eval('p', (p) => p.textContent.replace(/\D/g, '')));
    for (const b of await q.$$('button')) if ((await b.evaluate((e) => e.textContent)) === words[n - 1]) await b.click();
  }
  await shot(page, '390-05-quiz');
  await page.click('#quizForm button[type=submit]');
  await screen(page, 'password');
  await page.type('#pw1', PW);
  await page.type('#pw2', PW);
  await shot(page, '390-06-password');
  await page.click('#pwSubmit');
  await screen(page, 'home', 60000);
  await page.waitForFunction(() => /Synced at block/.test(document.getElementById('syncLine').textContent), { timeout: 30000 });
  ok('create: 12 words, quiz (wrong answer refused), password, vault saved, synced');
  const stored = await page.evaluate(() => new Promise((res, rej) => {
    const r = indexedDB.open('veinium-wallet');
    r.onsuccess = () => { const g = r.result.transaction('kv').objectStore('kv').get('vault'); g.onsuccess = () => res(JSON.stringify(g.result)); g.onerror = rej; };
    r.onerror = rej;
  }));
  if (words.some((w) => stored.includes(' ' + w + ' ')) || stored.includes(mnemonic)) throw new Error('mnemonic visible in storage');
  ok('vault in IndexedDB is ciphertext only (' + stored.length + ' bytes)');
  await overflowCheck(page, 'home 390');
  await shot(page, '390-07-home-empty');

  await page.click('#tabs [data-go="receive"]');
  await screen(page, 'receive');
  const addr = await text(page, '#recvAddr');
  if (!/^t[1-9A-HJ-NP-Za-km-z]{33}$/.test(addr)) throw new Error('receive address ' + addr);
  const qrStyle = await page.$eval('#qr svg path', (p) => { const s = getComputedStyle(p); return s.fill + ' / ' + s.stroke; }).catch(() => 'missing');
  if (qrStyle !== 'rgb(11, 10, 9) / none') throw new Error('QR code not drawn dark-on-light: ' + qrStyle);
  await overflowCheck(page, 'receive 390');
  await shot(page, '390-08-receive');
  ok('receive: address ' + addr + ' with QR (' + (await text(page, '#recvPath')) + ')');

  fs.writeFileSync(hold + '.fund', addr);
  await page.click('#tabs [data-go="home"]');
  await screen(page, 'home');
  const bal = await waitBalance(page, 25);
  await shot(page, '390-09-home-funded');
  ok('received 25 VNM from the node, balance ' + bal);

  await page.click('#tabs [data-go="send"]');
  await screen(page, 'send');
  await page.type('#sendTo', MAINNET);
  await page.waitForFunction(() => document.getElementById('toMsg').classList.contains('bad'));
  ok('send: mainnet address refused on regtest: "' + (await text(page, '#toMsg')) + '"');
  await page.$eval('#sendTo', (e) => { e.value = ''; });
  await page.type('#sendTo', OTHER);
  await page.waitForFunction(() => document.getElementById('toMsg').classList.contains('good'));
  await page.type('#sendAmt', '1000');
  await page.click('#reviewBtn');
  const tooMuch = await text(page, '#sendErr');
  if (!/insufficient/i.test(tooMuch)) throw new Error('overspend not refused: ' + tooMuch);
  ok('send: overspend refused: "' + tooMuch + '"');
  await page.$eval('#sendAmt', (e) => { e.value = ''; });
  await page.type('#sendAmt', '7.5');
  await overflowCheck(page, 'send 390');
  await shot(page, '390-10-send');
  await page.click('#reviewBtn');
  await screen(page, 'confirm');
  await shot(page, '390-11-confirm');
  ok('review: to ' + (await text(page, '#cTo')) + ', amount ' + (await text(page, '#cAmt')) + ', fee ' + (await text(page, '#cFee')));
  await page.click('#sendNow');
  await screen(page, 'sent');
  const txid = await text(page, '#sentTx');
  await shot(page, '390-12-sent');
  ok('broadcast through the API: ' + txid);

  await page.click('[data-screen="sent"] [data-go="home"]').catch(() => page.click('#tabs [data-go="home"]'));
  await page.click('#tabs [data-go="history"]');
  await screen(page, 'history');
  const end = Date.now() + 60000;
  for (;;) {
    const sub = await page.$$eval('#allTxs li', (l) => l.map((e) => e.textContent));
    if (sub.length >= 2 && sub.every((s) => /confirmation/.test(s))) break;
    if (Date.now() > end) throw new Error('history not confirmed: ' + sub.join(' | '));
    await page.click('#tabs [data-go="home"]'); await page.click('#refreshBtn'); await new Promise((r) => setTimeout(r, 2500));
    await page.click('#tabs [data-go="history"]');
  }
  const href = await page.$eval('#allTxs li a', (a) => a.href).catch(() => '');
  await shot(page, '390-13-history');
  ok('history: received + sent, confirmed, explorer link ' + href);

  await page.click('#tabs [data-go="home"]');
  const after = parseFloat(await text(page, '#balMain'));
  if (!(after < 25 - 7.5 + 0.0001 && after > 25 - 7.5 - 0.001)) throw new Error('balance after send ' + after);
  ok('balance after send: ' + after + ' VNM');

  await page.click('#tabs [data-go="settings"]');
  await screen(page, 'settings');
  await shot(page, '390-14-settings');
  await page.click('[data-screen="settings"] [data-go="reveal"]');
  await screen(page, 'reveal');
  await page.type('#revealPw', 'wrong password');
  await page.click('#revealForm button[type=submit]');
  await page.waitForFunction(() => document.getElementById('revealErr').textContent.length > 0);
  await page.$eval('#revealPw', (e) => { e.value = ''; });
  await page.type('#revealPw', PW);
  await page.click('#revealForm button[type=submit]');
  await page.waitForFunction(() => !document.getElementById('revealOut').hidden);
  const shown = await page.$$eval('#revealWords li', (l) => l.map((e) => e.textContent).join(' '));
  if (shown !== mnemonic) throw new Error('revealed phrase differs');
  await shot(page, '390-15-reveal');
  ok('settings: wrong password refused, phrase revealed after password');

  // lock, unlock, offline shell
  await page.click('#lockBtn');
  await screen(page, 'unlock');
  await shot(page, '390-16-unlock');
  await page.evaluate(() => navigator.serviceWorker.ready);
  await page.reload({ waitUntil: 'load' });
  await page.evaluate(() => navigator.serviceWorker.ready);
  await page.setOfflineMode(true);
  await page.reload({ waitUntil: 'load' });
  await screen(page, 'unlock', 30000);
  await page.type('#unlockPw', PW);
  await page.click('#unlockBtn');
  await screen(page, 'home');
  await page.waitForFunction(() => /Could not reach/.test(document.getElementById('syncLine').textContent), { timeout: 20000 });
  await shot(page, '390-17-offline');
  ok('offline: shell + signing engine from the service worker, unlock works, network error shown');
  await page.setOfflineMode(false);
  await ctx.close();

  // ---------------- desktop, 1440 px: restore the same wallet in a fresh profile
  const ctx2 = await browser.createBrowserContext();
  const d = await ctx2.newPage();
  watch(d, '1440');
  await d.setViewport({ width: 1440, height: 900 });
  await d.goto(base + '/', { waitUntil: 'load' });
  await screen(d, 'welcome');
  await overflowCheck(d, 'welcome 1440');
  await shot(d, '1440-01-welcome');
  await d.click('[data-screen="welcome"] [data-go="restore"]');
  await screen(d, 'restore');
  const inputs = await d.$$('#restoreWords input');
  const ws = mnemonic.split(' ');
  ws[3] = ws[3].slice(0, 4); // typed prefix: Enter picks the suggestion when unique, else type the word
  for (let i = 0; i < 12; i++) await inputs[i].type(i === 3 ? mnemonic.split(' ')[3] : ws[i]);
  await shot(d, '1440-02-restore');
  await d.click('#restoreForm button[type=submit]');
  await screen(d, 'password');
  await d.type('#pw1', 'another pass 99');
  await d.type('#pw2', 'another pass 99');
  await d.click('#pwSubmit');
  await screen(d, 'home', 60000);
  await d.waitForFunction(() => /Synced at block/.test(document.getElementById('syncLine').textContent), { timeout: 30000 });
  const rbal = parseFloat(await text(d, '#balMain'));
  if (Math.abs(rbal - after) > 1e-8) throw new Error(`restored balance ${rbal} != ${after}`);
  await overflowCheck(d, 'home 1440');
  await shot(d, '1440-03-home');
  ok('restore from 12 words in a fresh profile: same balance ' + rbal);
  for (const [tab, n] of [['receive', '04'], ['send', '05'], ['history', '06'], ['settings', '07']]) {
    await d.click(`#tabs [data-go="${tab}"]`);
    await screen(d, tab);
    await overflowCheck(d, tab + ' 1440');
    await shot(d, `1440-${n}-${tab}`);
  }
  // wipe
  await d.click('[data-screen="settings"] [data-go="wipe"]');
  await screen(d, 'wipe');
  for (const c of await d.$$('#wipeForm input[type=checkbox]')) await c.click();
  await d.type('#wipeWord', 'REMOVE');
  await d.click('#wipeForm button[type=submit]');
  await screen(d, 'welcome');
  ok('wipe: vault removed, back to welcome');
  await ctx2.close();
} catch (e) {
  problems.push('FAILED: ' + e.message);
} finally {
  await browser.close();
  fs.writeFileSync(hold + '.stop', '');
}
const fatal = problems.filter((p) => !/ERR_INTERNET_DISCONNECTED/.test(p)); // expected while testing offline
console.log(`\n${results.length} checks passed`);
if (fatal.length) { console.log('PROBLEMS:\n' + fatal.join('\n')); process.exit(1); }
