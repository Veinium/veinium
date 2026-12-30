// Veinium Wallet — UI controller. Plain JS, no framework, no third-party code.
// Secrets: the recovery phrase exists in clear only while being shown, typed, or handed to the WebAssembly
// engine (core.restore); it is stored only encrypted (vault.js) and never leaves the device.
import { loadCore, core } from './core.js';
import * as vault from './vault.js';

const GAP = 20;
const $ = (id) => document.getElementById(id);
const S = {
  cfg: null, settings: null, net: null, unlocked: false, info: null,
  addrs: [[], []], data: new Map(), tip: -1, utxos: [], history: [], sum: null, fee: 1000,
  pendingSent: new Set(), recvIndex: -1, draft: null, sendMax: false,
  newMnemonic: null, secretDraft: null, pwMode: 'create', quiz: null, replacing: false,
  lastActive: Date.now(), lockTimer: null, refreshTimer: null, syncing: null, gen: 0,
};

const LOCKED_SCREENS = new Set(['home', 'receive', 'send', 'confirm', 'sent', 'history', 'settings', 'reveal', 'change-pw', 'wipe']);
const TAB_SCREENS = new Set(['home', 'receive', 'send', 'history', 'settings']);

// ---------- small helpers

function show(el, on = true) { el.hidden = !on; }
function err(id, msg) { const e = $(id); e.textContent = msg ? msg[0].toUpperCase() + msg.slice(1) : ''; show(e, !!msg); }
function toast(msg, ms = 2600) {
  const t = $('toast'); t.textContent = msg; show(t, true);
  clearTimeout(toast.t); toast.t = setTimeout(() => show(t, false), ms);
}
function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
function fmt(sat, trim = true) {
  let s = core.formatAmount(sat);
  if (trim) s = s.replace(/(\.\d\d\d*?)0+$/, '$1');
  return s;
}
const dateFmt = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeStyle: 'short' });
function netCfg() { return S.cfg.networks[S.net]; }
function explorerTx(txid) { const e = netCfg()?.explorer; return e ? `${e}/tx/${txid}` : null; }
// networkOpen: the network can be selected. A configured mainnet can be selected before the launch too, so that
// its addresses exist for miners; networkLive says whether its chain can be queried (mainnet: from the launch on).
function networkOpen(name) { return !!S.cfg.networks[name]; }
function networkLive(name) {
  if (!S.cfg.networks[name]) return false;
  return name !== 'mainnet' || Date.now() / 1000 >= S.cfg.launchTime;
}
function launchLabel() {
  return new Date(S.cfg.launchTime * 1000).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' }) + ' UTC';
}

async function api(path, opts = {}) {
  const r = await fetch(netCfg().api + path, { credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', ...opts });
  let j = null;
  try { j = await r.json(); } catch { /* not JSON */ }
  if (!r.ok) throw new Error((j && j.error) || `server error (${r.status})`);
  return j;
}

// ---------- navigation (hash routes, so the phone's back button works)

function go(name) {
  if (location.hash !== '#/' + name) location.hash = '#/' + name; else render(name);
}

function render(name) {
  if (!document.querySelector(`[data-screen="${name}"]`)) name = S.unlocked ? 'home' : 'welcome';
  if (LOCKED_SCREENS.has(name) && !S.unlocked) name = S.hasVault ? 'unlock' : 'welcome';
  if (name === 'create-words' && !S.newMnemonic) name = 'welcome';
  if (name === 'quiz' && !S.quiz) name = S.unlocked ? 'home' : 'welcome';
  if (name === 'password' && !S.newMnemonic && !S.secretDraft) name = 'welcome';
  if (name === 'confirm' && !S.draft) name = 'send';
  if (['welcome', 'create-intro', 'restore'].includes(name) && S.unlocked) name = 'home';
  if (name !== 'reveal') clearReveal();
  for (const s of document.querySelectorAll('[data-screen]')) s.hidden = s.dataset.screen !== name;
  S.screen = name;
  show($('tabs'), S.unlocked && TAB_SCREENS.has(name));
  for (const b of $('tabs').querySelectorAll('button')) {
    if (b.dataset.go === name) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
  }
  const h = document.querySelector(`[data-screen="${name}"] h1`);
  if (h && name !== 'boot') h.focus({ preventScroll: true });
  window.scrollTo(0, 0);
  const hook = onShow[name];
  if (hook) hook();
}

const onShow = {
  receive: renderReceive,
  send: prepareSend,
  history: () => renderTxs($('allTxs'), S.history, $('noHist')),
  settings: renderSettings,
  'create-intro': () => $('introForm').reset(),
  restore: () => { if (!$('restoreWords').children.length) buildRestoreGrid(12); },
  unlock: () => { $('unlockPw').value = ''; err('unlockErr'); },
  'change-pw': () => { $('cpForm').reset(); err('cpErr'); },
  wipe: () => { $('wipeForm').reset(); err('wipeErr'); },
  reveal: () => { $('revealForm').reset(); err('revealErr'); show($('revealForm'), true); show($('revealOut'), false); },
};

document.addEventListener('click', (e) => {
  const t = e.target.closest('[data-go]');
  if (t) { e.preventDefault(); go(t.dataset.go); }
  const b = e.target.closest('[data-backup]');
  if (b) { e.preventDefault(); go('reveal'); }
});
window.addEventListener('hashchange', () => render(location.hash.replace(/^#\//, '') || 'welcome'));

// ---------- boot

async function boot() {
  try {
    if ('serviceWorker' in navigator && (location.protocol === 'https:' || ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname))) {
      navigator.serviceWorker.register('/sw.js', { scope: '/' }).catch(() => {});
    }
    if (!window.isSecureContext || !crypto.subtle || !window.indexedDB) {
      throw new Error('This page must be opened over HTTPS (secure storage is unavailable).');
    }
    const [cfg, settings] = await Promise.all([
      fetch('/config.json', { cache: 'no-store', credentials: 'omit' }).then((r) => r.json()),
      vault.loadSettings(),
    ]);
    S.cfg = cfg; S.settings = settings;
    $('bootMsg').textContent = 'Loading the signing engine…';
    await loadCore();
    pickNetwork();
    S.hasVault = !!(await vault.loadVault());
    document.body.classList.remove('booting');
    const want = location.hash.replace(/^#\//, '');
    render(S.hasVault ? 'unlock' : (['create-intro', 'restore'].includes(want) ? want : 'welcome'));
    history.replaceState(null, '', '#/' + S.screen);
  } catch (e) {
    $('bootMsg').textContent = 'The wallet could not start: ' + e.message;
  }
}

function pickNetwork() {
  let n = S.settings.network;
  if (!n || !networkOpen(n)) n = networkOpen(S.cfg.default) ? S.cfg.default : Object.keys(S.cfg.networks).find(networkOpen);
  S.net = n;
  const b = $('netBadge');
  b.textContent = n === 'mainnet' ? 'Mainnet' : n;
  b.classList.toggle('main', n === 'mainnet');
  show(b, true);
}

// ---------- create

$('introForm').addEventListener('submit', (e) => {
  e.preventDefault();
  S.newMnemonic = core.newMnemonic(12);
  S.secretDraft = null;
  fillWords($('newWords'), S.newMnemonic);
  $('newWords').classList.add('blur');
  show($('revealBtn'), true);
  $('wroteBtn').disabled = true;
  go('create-words');
});

$('revealBtn').addEventListener('click', () => {
  $('newWords').classList.remove('blur');
  show($('revealBtn'), false);
  $('wroteBtn').disabled = false;
});

$('wroteBtn').addEventListener('click', () => startQuiz(S.newMnemonic, 'create'));

function fillWords(ol, mnemonic) {
  ol.replaceChildren(...mnemonic.split(' ').map((w) => el('li', null, w)));
}

function shuffle(a) {
  const r = crypto.getRandomValues(new Uint32Array(a.length));
  for (let i = a.length - 1; i > 0; i--) { const j = r[i] % (i + 1); [a[i], a[j]] = [a[j], a[i]]; }
  return a;
}

function startQuiz(mnemonic, mode) {
  const words = mnemonic.split(' ');
  const pos = shuffle([...words.keys()]).slice(0, 3).sort((a, b) => a - b);
  S.quiz = { mode, words, pos, picked: {} };
  const box = $('quizQs');
  box.replaceChildren();
  for (const p of pos) {
    const q = el('div', 'quiz-q');
    q.append(el('p', null, `Word #${p + 1}`));
    const others = shuffle(words.filter((w) => w !== words[p]).filter((w, i, a) => a.indexOf(w) === i)).slice(0, 3);
    const opts = el('div', 'opts');
    opts.setAttribute('role', 'group');
    opts.setAttribute('aria-label', `Word number ${p + 1}`);
    for (const w of shuffle([words[p], ...others])) {
      const b = el('button', null, w);
      b.type = 'button';
      b.setAttribute('aria-pressed', 'false');
      b.addEventListener('click', () => {
        S.quiz.picked[p] = w;
        err('quizErr');
        for (const x of opts.children) x.setAttribute('aria-pressed', String(x === b));
      });
      opts.append(b);
    }
    q.append(opts);
    box.append(q);
  }
  err('quizErr');
  $('quizStep').textContent = mode === 'create' ? 'Step 3 of 4' : 'Backup check';
  show($('quizSkip'), mode === 'create');
  go('quiz');
}

$('quizForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const q = S.quiz;
  const ok = q.pos.every((p) => q.picked[p] === q.words[p]);
  if (!ok) { err('quizErr', 'Not quite. Check the words you wrote down, in order.'); return; }
  if (q.mode === 'create') {
    S.backupDone = true;
    S.pwMode = 'create';
    S.quiz = null;
    go('password');
  } else {
    S.settings.backedUp = true;
    await vault.saveSettings(S.settings);
    S.quiz = null;
    toast('Backup confirmed. Keep the paper safe.');
    go('home');
  }
});
$('quizBack').addEventListener('click', () => go(S.quiz && S.quiz.mode === 'create' ? 'create-words' : 'reveal'));
$('quizSkip').addEventListener('click', () => {
  if (!confirm('Skip the check? You will be reminded to back up your recovery phrase until you do.')) return;
  S.backupDone = false; S.pwMode = 'create'; S.quiz = null;
  go('password');
});

// ---------- password (create and restore)

function strength(pw) {
  let classes = 0;
  for (const re of [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/]) if (re.test(pw)) classes++;
  return Math.min(100, pw.length * 5 + classes * 8);
}
$('pw1').addEventListener('input', () => {
  const s = strength($('pw1').value);
  $('pwMeter').style.width = s + '%';
  $('pwHint').textContent = s < 50 ? 'Weak: add more words or characters.' : s < 80 ? 'Good. Longer is even better.' : 'Strong.';
});
onShow.password = () => {
  $('pwForm').reset(); $('pwMeter').style.width = '0'; err('pwErr');
  const create = S.pwMode === 'create';
  $('pwStep').textContent = create ? 'Step 4 of 4' : 'Last step';
  $('pwSubmit').textContent = create ? 'Create my wallet' : 'Restore my wallet';
};
$('pwBack').addEventListener('click', () => go(S.pwMode === 'create' ? 'create-words' : 'restore'));

$('pwForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const a = $('pw1').value, b = $('pw2').value;
  if (a.length < 8) return err('pwErr', 'Use at least 8 characters.');
  if (a !== b) return err('pwErr', 'The two passwords differ.');
  const secret = S.pwMode === 'create' ? { mnemonic: S.newMnemonic, passphrase: '' } : S.secretDraft;
  if (!secret) return go('welcome');
  $('pwSubmit').disabled = true;
  $('pwSubmit').textContent = 'Encrypting…';
  try {
    core.restore(secret.mnemonic, secret.passphrase, S.net); // validates before anything is stored
    await vault.saveVault(await vault.seal(secret, a));
    S.settings.backedUp = S.pwMode === 'create' ? !!S.backupDone : true;
    S.settings.network = S.net;
    S.settings.scan = {};
    await vault.saveSettings(S.settings);
    S.hasVault = true;
    S.newMnemonic = null; S.secretDraft = null; S.replacing = false;
    $('newWords').replaceChildren(); clearRestoreGrid();
    await afterUnlock();
  } catch (x) {
    err('pwErr', x.message);
  } finally {
    $('pwSubmit').disabled = false;
    onShow.password && ($('pwSubmit').textContent = S.pwMode === 'create' ? 'Create my wallet' : 'Restore my wallet');
  }
});

// ---------- restore

function buildRestoreGrid(n) {
  const ol = $('restoreWords');
  const old = [...ol.querySelectorAll('input')].map((i) => i.value);
  ol.replaceChildren();
  for (let i = 0; i < n; i++) {
    const li = el('li');
    const inp = el('input');
    Object.assign(inp, { type: 'text', autocomplete: 'off', spellcheck: false, value: old[i] || '' });
    inp.setAttribute('autocapitalize', 'off');
    inp.setAttribute('autocorrect', 'off');
    inp.setAttribute('aria-label', `Word ${i + 1}`);
    inp.dataset.i = i;
    li.append(inp);
    ol.append(li);
  }
  for (const b of document.querySelectorAll('.seg button')) b.setAttribute('aria-checked', String(+b.dataset.words === n));
}
function clearRestoreGrid() { for (const i of $('restoreWords').querySelectorAll('input')) i.value = ''; $('bip39pass').value = ''; $('suggest').replaceChildren(); }

for (const b of document.querySelectorAll('.seg button')) b.addEventListener('click', () => buildRestoreGrid(+b.dataset.words));

$('restoreWords').addEventListener('paste', (e) => {
  const text = (e.clipboardData || window.clipboardData).getData('text');
  const words = text.trim().toLowerCase().split(/\s+/);
  if (words.length < 2) return;
  e.preventDefault();
  if (words.length > 12) buildRestoreGrid(24);
  const inputs = [...$('restoreWords').querySelectorAll('input')];
  const start = +e.target.dataset.i || 0;
  words.forEach((w, k) => { if (inputs[start + k]) inputs[start + k].value = w; });
  inputs.forEach(markWord);
  (inputs[Math.min(start + words.length, inputs.length - 1)]).focus();
});

function markWord(inp) {
  const w = inp.value.trim().toLowerCase();
  inp.classList.toggle('good', !!w && core.isWord(w));
  inp.classList.toggle('bad', !!w && !core.isWord(w) && core.suggest(w).length === 0);
}

$('restoreWords').addEventListener('input', (e) => {
  const inp = e.target;
  const v = inp.value.trim().toLowerCase();
  markWord(inp);
  const box = $('suggest');
  box.replaceChildren();
  if (!v || core.isWord(v)) return;
  for (const w of core.suggest(v)) {
    const b = el('button', null, w);
    b.type = 'button';
    b.addEventListener('click', () => {
      inp.value = w; markWord(inp); box.replaceChildren();
      const next = $('restoreWords').querySelector(`input[data-i="${+inp.dataset.i + 1}"]`);
      (next || inp).focus();
    });
    box.append(b);
  }
});
$('restoreWords').addEventListener('keydown', (e) => {
  if ((e.key === ' ' || e.key === 'Enter') && e.target.matches('input')) {
    const s = core.suggest(e.target.value.trim().toLowerCase());
    if (s.length === 1) e.target.value = s[0];
    markWord(e.target);
    const next = $('restoreWords').querySelector(`input[data-i="${+e.target.dataset.i + 1}"]`);
    if (next) { e.preventDefault(); next.focus(); $('suggest').replaceChildren(); }
  }
});

$('restoreForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const inputs = [...$('restoreWords').querySelectorAll('input')];
  const words = inputs.map((i) => i.value.trim().toLowerCase());
  const missing = words.findIndex((w) => !w);
  if (missing >= 0) { inputs[missing].focus(); return err('restoreErr', `Word ${missing + 1} is empty.`); }
  try {
    const m = core.checkMnemonic(words.join(' '));
    S.secretDraft = { mnemonic: m, passphrase: $('bip39pass').value.normalize('NFKD') };
    S.newMnemonic = null;
    S.pwMode = 'restore';
    err('restoreErr');
    go('password');
  } catch (x) {
    const m = /word (\d+)/.exec(x.message);
    if (m) inputs[+m[1] - 1].classList.add('bad');
    err('restoreErr', x.message.replace(/^invalid recovery phrase: /, ''));
  }
});

// ---------- unlock / lock

$('unlockForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('unlockBtn');
  btn.disabled = true; btn.textContent = 'Unlocking…'; err('unlockErr');
  try {
    const secret = await vault.open(await vault.loadVault(), $('unlockPw').value);
    core.restore(secret.mnemonic, secret.passphrase, S.net);
    secret.mnemonic = null;
    $('unlockPw').value = '';
    await afterUnlock();
  } catch (x) {
    await new Promise((r) => setTimeout(r, 600));
    err('unlockErr', x.message);
  } finally {
    btn.disabled = false; btn.textContent = 'Unlock';
  }
});

$('forgotBtn').addEventListener('click', () => {
  if (!confirm('To set a new password, restore the wallet from its recovery phrase. This replaces the wallet stored on this device. Continue?')) return;
  S.replacing = true;
  buildRestoreGrid(12);
  go('restore');
});
$('restoreBack').addEventListener('click', (e) => { if (S.hasVault) { e.stopPropagation(); go('unlock'); } });

async function afterUnlock() {
  S.unlocked = true;
  document.body.classList.add('unlocked');
  show($('lockBtn'), true);
  S.addrs = [[], []]; S.data = new Map(); S.recvIndex = -1;
  armAutolock();
  go('home');
  await sync(true);
  clearInterval(S.refreshTimer);
  S.refreshTimer = setInterval(() => { if (!document.hidden && S.unlocked) sync(false); }, 30000);
}

function lock(reason) {
  try { core.lock(); } catch { /* engine gone */ }
  S.unlocked = false;
  S.gen++; S.syncing = null; // a sync still in flight is abandoned; the next unlock starts its own
  S.addrs = [[], []]; S.data = new Map(); S.utxos = []; S.history = []; S.sum = null; S.draft = null;
  clearInterval(S.refreshTimer); clearTimeout(S.lockTimer);
  document.body.classList.remove('unlocked');
  show($('lockBtn'), false);
  for (const id of ['recentTxs', 'allTxs', 'qr']) $(id).replaceChildren();
  $('recvAddr').textContent = ''; $('sendForm').reset();
  if (reason) toast(reason);
  go(S.hasVault ? 'unlock' : 'welcome');
}
$('lockBtn').addEventListener('click', () => lock('Wallet locked.'));

function armAutolock() {
  clearTimeout(S.lockTimer);
  if (!S.unlocked) return;
  S.lastActive = Date.now();
  S.lockTimer = setTimeout(() => lock('Locked after inactivity.'), (S.settings.autolock || 5) * 60000);
}
for (const ev of ['pointerdown', 'keydown', 'touchstart']) document.addEventListener(ev, () => { if (S.unlocked) armAutolock(); }, { passive: true });
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && S.unlocked && Date.now() - S.lastActive > (S.settings.autolock || 5) * 60000) lock('Locked after inactivity.');
});

// ---------- sync

function derive(chain, upTo) {
  const have = S.addrs[chain].length;
  if (upTo > have) S.addrs[chain].push(...core.deriveAddresses(chain, have, upTo - have));
}
function lastUsed(chain) {
  let last = -1;
  for (const a of S.addrs[chain]) { const d = S.data.get(a.address); if (d && d.used) last = a.index; }
  return last;
}

async function sync(first) {
  if (S.syncing) return S.syncing;
  // The flag is cleared through the promise itself, never from inside the function: before the mainnet launch the
  // body below finishes without a single await, so a "finally" inside it would run before the assignment and leave
  // a finished promise here for the life of the page (the next unlock then derived no address at all).
  const gen = S.gen;
  const run = (async () => {
    $('syncLine').textContent = 'Syncing…';
    try {
      const saved = S.settings.scan[S.net] || {};
      derive(0, Math.max(GAP, saved.r || 0));
      derive(1, Math.max(GAP, saved.c || 0));
      if (!networkLive(S.net)) { // mainnet before the launch: addresses only, there is no chain to read yet
        S.tip = -1;
        rebuild();
        $('syncLine').textContent = `Mainnet mining starts on ${launchLabel()}. Your address is ready: you can give it to a pool or a miner now. Balances appear after the launch.`;
        return;
      }
      let todo = [...S.addrs[0], ...S.addrs[1]].map((a) => a.address);
      let tip = -1;
      for (let round = 0; todo.length && round < 50; round++) {
        for (let i = 0; i < todo.length; i += 200) {
          const res = await api('/wallet/sync', { method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ addresses: todo.slice(i, i + 200) }) });
          if (gen !== S.gen) return; // locked meanwhile: this answer belongs to the previous session
          tip = res.tip;
          for (const a of res.addresses) S.data.set(a.address, a);
        }
        todo = [];
        for (const c of [0, 1]) { // BIP44 gap limit: keep GAP unused addresses after the last used one
          const need = lastUsed(c) + 1 + GAP;
          const before = S.addrs[c].length;
          if (need > before) { derive(c, need); todo.push(...S.addrs[c].slice(before).map((a) => a.address)); }
        }
      }
      S.tip = tip;
      const scan = { r: S.addrs[0].length, c: S.addrs[1].length };
      if (JSON.stringify(scan) !== JSON.stringify(S.settings.scan[S.net])) {
        S.settings.scan[S.net] = scan;
        vault.saveSettings(S.settings);
      }
      try { S.fee = (await api('/fee')).feerate || 1000; } catch { /* keep the previous rate */ }
      if (gen !== S.gen) return;
      rebuild();
      $('syncLine').textContent = `Synced at block ${tip.toLocaleString('en-US')} · ${new Date().toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}`;
    } catch (x) {
      if (gen !== S.gen) return;
      $('syncLine').textContent = 'Could not reach the network: ' + x.message;
      if (first) toast('Offline: showing nothing until the network is reachable.');
    }
  })();
  S.syncing = run;
  run.finally(() => { if (S.syncing === run) S.syncing = null; });
  return run;
}

function rebuild() {
  const pos = new Map();
  for (const c of [0, 1]) for (const a of S.addrs[c]) pos.set(a.address, a);
  const utxos = [];
  const hist = new Map();
  for (const [addr, d] of S.data) {
    const p = pos.get(addr);
    if (!p) continue;
    for (const u of d.utxos) {
      utxos.push({ txid: u.txid, vout: u.vout, value: u.value, address: addr, chain: p.chain, index: p.index,
        height: u.height, confirmations: u.confirmations, coinbase: u.coinbase,
        trusted: u.height === -1 && (p.chain === 1 || S.pendingSent.has(u.txid)) });
    }
    for (const h of d.history) {
      const e = hist.get(h.txid) || { txid: h.txid, delta: 0, height: h.height, time: h.time };
      e.delta += h.delta;
      if (h.height > e.height) e.height = h.height;
      if (h.time) e.time = h.time;
      hist.set(h.txid, e);
    }
  }
  for (const id of S.pendingSent) if ((hist.get(id)?.height ?? -1) >= 0) S.pendingSent.delete(id); // confirmed
  S.utxos = utxos;
  const key = (h) => (h.height === -1 ? Infinity : h.height);
  S.history = [...hist.values()].sort((a, b) => (key(b) - key(a)) || ((b.time || 0) - (a.time || 0)) || (a.txid < b.txid ? -1 : 1));
  S.sum = core.summary(utxos, S.fee);
  // receive address: the first unused one (or the one already shown, while still unused)
  const firstUnused = S.addrs[0].find((a) => !S.data.get(a.address)?.used);
  if (S.recvIndex < 0 || S.data.get(S.addrs[0][S.recvIndex]?.address)?.used) S.recvIndex = firstUnused ? firstUnused.index : 0;
  renderHome();
  if (S.screen === 'history') renderTxs($('allTxs'), S.history, $('noHist'));
  if (S.screen === 'receive') renderReceive();
}

// ---------- home / history

function renderHome() {
  const s = S.sum || { confirmed: 0, pending: 0, immature: 0 };
  $('balMain').textContent = core.formatAmount(s.confirmed);
  $('balPending').textContent = fmt(s.pending);
  $('balImmature').textContent = fmt(s.immature);
  show($('backupBanner'), !S.settings.backedUp);
  renderTxs($('recentTxs'), S.history.slice(0, 6), $('noTxs'));
}
$('backupNow').addEventListener('click', () => go('reveal'));
$('refreshBtn').addEventListener('click', async () => { await sync(false); toast('Up to date.'); });

function renderTxs(ul, list, emptyEl) {
  ul.replaceChildren();
  show(emptyEl, list.length === 0);
  for (const h of list) {
    const incoming = h.delta >= 0;
    const li = el('li', incoming ? 'in' : 'out');
    if (h.height === -1) li.classList.add('pend');
    const url = explorerTx(h.txid);
    const a = el(url ? 'a' : 'div');
    if (url) { a.href = url; a.target = '_blank'; a.rel = 'noopener noreferrer'; }
    else a.className = 'row';
    const ico = el('span', 'ico');
    ico.innerHTML = incoming
      ? '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4v13M6 11l6 6 6-6"/></svg>'
      : '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 20V7M6 13l6-6 6 6"/></svg>';
    const mid = el('span');
    mid.append(el('span', 'ttl', incoming ? 'Received' : 'Sent'), el('br'));
    const conf = h.height === -1 ? 0 : S.tip - h.height + 1;
    const when = h.time ? dateFmt.format(new Date(h.time * 1000)) : '';
    mid.append(el('span', 'sub', h.height === -1 ? 'Pending · waiting for a block' : `${when} · ${conf.toLocaleString('en-US')} confirmation${conf === 1 ? '' : 's'}`));
    const amt = el('span', 'amt', (incoming ? '+' : '−') + fmt(Math.abs(h.delta)));
    a.append(ico, mid, amt);
    a.setAttribute('aria-label', `${incoming ? 'Received' : 'Sent'} ${fmt(Math.abs(h.delta))} VNM, ${h.height === -1 ? 'pending' : when}`);
    li.append(a);
    ul.append(li);
  }
}

// ---------- receive

function renderReceive() {
  if (!S.unlocked) return;
  if (!S.addrs[0].length) derive(0, GAP); // never an empty Receive screen: the address comes from the keys, not the network
  const a = S.addrs[0][Math.max(0, S.recvIndex)];
  $('recvAddr').textContent = a.address;
  $('qr').innerHTML = core.qrSVG('veinium:' + a.address); // SVG built by internal/qr from a derived address
  $('recvPath').textContent = `Address #${a.index + 1} · ${a.path}`;
  $('recvLead').textContent = S.net !== 'mainnet' ? `This is a ${S.net} address: send only ${S.net} VNM to it.`
    : networkLive('mainnet') ? 'Share this address or let the sender scan the code.'
      : `This is your mainnet address. You can give it to a pool or a miner now; nothing can be received before the launch on ${launchLabel()}.`;
  show($('recvBackup'), !S.settings.backedUp);
}
$('copyAddr').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText($('recvAddr').textContent); toast('Address copied.'); }
  catch { toast('Select the address and copy it.'); }
});
$('newAddr').addEventListener('click', () => {
  const next = S.recvIndex + 1;
  if (next > lastUsed(0) + GAP - 1) { toast('Use one of your unused addresses first.'); return; }
  derive(0, next + 1);
  S.recvIndex = next;
  renderReceive();
  toast('New address ready.');
});

// ---------- send

function spendable() { return S.utxos; }
function feeRate() { return document.querySelector('input[name=fee]:checked').value === 'fast' ? S.fee * 2 : S.fee; }
function changeTarget() {
  const c = S.addrs[1].find((a) => !S.data.get(a.address)?.used) || S.addrs[1][S.addrs[1].length - 1];
  return c;
}

function sendClosed() { return !networkLive(S.net); } // mainnet before the launch: nothing to spend, nothing is signed
function prepareSend() {
  err('sendErr');
  const closed = sendClosed();
  $('sendClosed').textContent = closed ? `Sending opens after the mainnet launch on ${launchLabel()}. Until then this wallet shows your mainnet addresses only.` : '';
  show($('sendClosed'), closed);
  for (const c of $('sendForm').querySelectorAll('textarea, input, button')) c.disabled = closed;
  $('sendAvail').textContent = fmt(S.sum ? S.sum.confirmed + S.utxos.filter((u) => u.trusted).reduce((t, u) => t + u.value, 0) : 0);
  $('feeNormal').textContent = `~${fmt(core.feeFor(1, 2, S.fee))} VNM`;
  $('feeFast').textContent = `~${fmt(core.feeFor(1, 2, S.fee * 2))} VNM`;
}

let toTimer;
$('sendTo').addEventListener('input', () => {
  clearTimeout(toTimer);
  toTimer = setTimeout(checkTo, 250);
});
function checkTo() {
  const v = $('sendTo').value.trim().replace(/^veinium:/i, '');
  const msg = $('toMsg');
  $('sendTo').classList.remove('good', 'bad'); msg.className = 'field-msg';
  if (!v) { msg.textContent = ''; return false; }
  try {
    core.validateAddress(v, S.net);
    msg.textContent = 'Valid address.'; msg.classList.add('good'); $('sendTo').classList.add('good');
    return true;
  } catch (x) {
    msg.textContent = x.message; msg.classList.add('bad'); $('sendTo').classList.add('bad');
    return false;
  }
}
$('sendAmt').addEventListener('input', () => { S.sendMax = false; $('amtMsg').textContent = ''; err('sendErr'); });
$('maxBtn').addEventListener('click', () => {
  if (sendClosed()) return;
  const max = core.summary(spendable(), feeRate()).max;
  if (!max) { toast('Nothing to send yet.'); return; }
  $('sendAmt').value = core.formatAmount(max);
  S.sendMax = true;
  $('amtMsg').textContent = 'Everything, minus the network fee.';
});
for (const r of document.querySelectorAll('input[name=fee]')) r.addEventListener('change', () => { if (S.sendMax) $('maxBtn').click(); });

$('sendForm').addEventListener('submit', (e) => {
  e.preventDefault();
  err('sendErr');
  if (sendClosed()) return prepareSend();
  if (!checkTo()) { $('sendTo').focus(); return err('sendErr', $('toMsg').textContent || 'Enter the recipient address.'); }
  let value;
  try { value = core.parseAmount($('sendAmt').value.replace(',', '.')); } catch (x) { $('sendAmt').focus(); return err('sendErr', x.message); }
  if (!S.sendMax && value <= 0) return err('sendErr', 'Enter an amount.');
  const to = $('sendTo').value.trim().replace(/^veinium:/i, '');
  const change = changeTarget();
  try {
    S.draft = core.buildAndSign(spendable(), [{ address: to, value }], feeRate(), change.address, change.index, S.sendMax);
  } catch (x) {
    return err('sendErr', x.message);
  }
  $('cTo').textContent = to;
  $('cAmt').textContent = core.formatAmount(S.draft.amount) + ' VNM';
  $('cFee').textContent = core.formatAmount(S.draft.fee) + ' VNM';
  $('cTotal').textContent = core.formatAmount(S.draft.amount + S.draft.fee) + ' VNM';
  const avail = S.sum.confirmed + S.utxos.filter((u) => u.trusted).reduce((t, u) => t + u.value, 0);
  $('cLeft').textContent = core.formatAmount(Math.max(0, avail - S.draft.amount - S.draft.fee)) + ' VNM';
  err('confirmErr');
  go('confirm');
});

$('sendNow').addEventListener('click', async () => {
  const d = S.draft;
  if (!d) return go('send');
  const btn = $('sendNow');
  btn.disabled = true; btn.textContent = 'Sending…';
  try {
    const r = await api('/tx/broadcast', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ hex: d.hex }) });
    if (r.txid !== d.txid) throw new Error('the network returned another transaction id');
    S.pendingSent.add(d.txid);
    $('sentLead').textContent = `${fmt(d.amount)} VNM are on their way. They count as confirmed after the next block.`;
    $('sentTx').textContent = d.txid;
    const url = explorerTx(d.txid);
    show($('sentLink'), !!url);
    if (url) $('sentLink').href = url;
    S.draft = null; S.sendMax = false;
    $('sendForm').reset(); $('toMsg').textContent = ''; $('amtMsg').textContent = '';
    go('sent');
    setTimeout(() => sync(false), 1200);
  } catch (x) {
    err('confirmErr', x.message);
  } finally {
    btn.disabled = false; btn.textContent = 'Send now';
  }
});

// ---------- settings

function renderSettings() {
  const sel = $('netSelect');
  sel.replaceChildren();
  for (const n of ['mainnet', 'testnet', 'regtest']) {
    if (!S.cfg.networks[n] && n !== 'mainnet') continue;
    const o = el('option', null, n === 'mainnet' ? (!S.cfg.networks.mainnet ? 'Mainnet (not available here)' : networkLive('mainnet') ? 'Mainnet' : `Mainnet (mining starts ${launchLabel()})`) : n[0].toUpperCase() + n.slice(1));
    o.value = n;
    o.disabled = !networkOpen(n);
    o.selected = n === S.net;
    sel.append(o);
  }
  $('netHint').textContent = S.net === 'mainnet' ? (networkLive('mainnet') ? 'Real VNM.' : `Real VNM, from the launch on ${launchLabel()}. Until then the wallet shows your mainnet addresses only.`) : 'Test coins have no value. The same recovery phrase gives different addresses on each network.';
  $('autolock').value = String(S.settings.autolock || 5);
  const info = S.addrs[0][0]?.path?.split('/').slice(0, 4).join('/');
  $('acctPath').textContent = info || '';
  $('aboutLine').textContent = `Veinium Wallet · ${S.net} · signing engine ${globalThis.veiniumCore?.version || ''}`;
}
$('netSelect').addEventListener('change', async () => {
  const n = $('netSelect').value;
  if (!networkOpen(n) || n === S.net) return;
  S.settings.network = n;
  await vault.saveSettings(S.settings);
  pickNetwork();
  lock(`Unlock to open your ${n} wallet.`);
});
$('autolock').addEventListener('change', async () => {
  S.settings.autolock = +$('autolock').value;
  await vault.saveSettings(S.settings);
  armAutolock();
});

$('revealForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const s = await vault.open(await vault.loadVault(), $('revealPw').value);
    $('revealPw').value = '';
    fillWords($('revealWords'), s.mnemonic);
    S.revealed = s.mnemonic;
    show($('revealPass'), !!s.passphrase);
    show($('revealForm'), false);
    show($('revealOut'), true);
  } catch (x) {
    await new Promise((r) => setTimeout(r, 600));
    err('revealErr', x.message);
  }
});
function clearReveal() {
  $('revealWords').replaceChildren();
  S.revealed = null;
}
$('revealQuiz').addEventListener('click', () => { const m = S.revealed; startQuiz(m, 'later'); });
$('revealDone').addEventListener('click', () => go('settings'));

$('cpForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const n1 = $('cpNew').value, n2 = $('cpNew2').value;
  if (n1.length < 8) return err('cpErr', 'Use at least 8 characters.');
  if (n1 !== n2) return err('cpErr', 'The two new passwords differ.');
  try {
    const s = await vault.open(await vault.loadVault(), $('cpOld').value);
    await vault.saveVault(await vault.seal(s, n1));
    $('cpForm').reset();
    toast('Password changed.');
    go('settings');
  } catch (x) {
    err('cpErr', x.message);
  }
});

$('wipeForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  if ($('wipeWord').value.trim().toUpperCase() !== 'REMOVE') return err('wipeErr', 'Type REMOVE to confirm.');
  await vault.wipe();
  S.settings = await vault.loadSettings();
  S.hasVault = false;
  lock('Wallet removed from this device.');
  go('welcome');
});
$('wipeCancel').addEventListener('click', () => go('settings'));

boot();
