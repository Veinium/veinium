/* Veinium Wallet front end. No framework, no external resource; the DOM is built with textContent only (never
   innerHTML with data). Talks to the local wallet server with the per-launch session token. */
"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const qsa = (sel, root) => Array.from((root || document).querySelectorAll(sel));
  const DICT = window.VW_I18N;
  const S = {
    session: null, lang: "en", state: null, page: "overview", lastBlocks: -1,
    tx: { skip: 0, count: 25, filter: "all", q: "", more: false },
    recv: { address: "", label: "" }, mineAlgo: "auto", pending: null, sentTxid: "",
    timers: {}, stopped: false,
  };

  // ---------- i18n
  function t(key, vars) {
    let s = (DICT[S.lang] && DICT[S.lang][key]) || DICT.en[key] || key;
    if (vars) for (const k in vars) s = s.split("{" + k + "}").join(String(vars[k]));
    return s;
  }
  function applyI18n() {
    document.documentElement.lang = S.lang;
    qsa("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
    qsa("[data-i18n-ph]").forEach((el) => { el.placeholder = t(el.dataset.i18nPh); });
    qsa("[data-i18n-title]").forEach((el) => { el.title = t(el.dataset.i18nTitle); });
    qsa(".lang button").forEach((b) => b.classList.toggle("on", b.dataset.lang === S.lang));
    setTitle();
    if (S.state) renderState();
    refreshPage();
  }
  function setLang(l) {
    S.lang = l === "fr" ? "fr" : "en";
    try { localStorage.setItem("vw.lang", S.lang); } catch (e) { /* private mode */ }
    applyI18n();
  }

  // ---------- formatting
  function group(intStr) {
    const sep = S.lang === "fr" ? " " : ",";
    return intStr.replace(/\B(?=(\d{3})+(?!\d))/g, sep);
  }
  // amount strings come from the server as "-12.34000000" (exact decimals)
  function fmtAmt(s, opts) {
    opts = opts || {};
    if (s === undefined || s === null || s === "") return "–";
    let neg = s[0] === "-"; if (neg) s = s.slice(1);
    let [ip, fp] = s.split("."); fp = (fp || "").replace(/0+$/, "");
    const minDec = opts.minDec === undefined ? 2 : opts.minDec;
    while (fp.length < minDec) fp += "0";
    const dec = S.lang === "fr" ? "," : ".";
    let out = group(ip) + (fp ? dec + fp : "");
    if (opts.sign && !neg && s !== "0.00000000") out = "+" + out;
    return (neg ? "−" : "") + out;
  }
  // display rounding (reward figures); exact strings stay exact everywhere else
  function fmtRound(s, d) { return fmtAmt(Number(s).toFixed(d)); }
  function isZero(s) { return !s || /^-?0(\.0*)?$/.test(s); }
  function fmtNum(n, d) {
    return new Intl.NumberFormat(S.lang === "fr" ? "fr-FR" : "en-US", { maximumFractionDigits: d === undefined ? 0 : d }).format(n);
  }
  function fmtHash(h) {
    const units = ["H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"];
    let i = 0; while (h >= 1000 && i < units.length - 1) { h /= 1000; i++; }
    return fmtNum(h, h < 10 ? 2 : 1) + " " + units[i];
  }
  function fmtDiff(d) {
    if (!d) return "0";
    if (d < 0.001) return new Intl.NumberFormat(S.lang === "fr" ? "fr-FR" : "en-US", { notation: "scientific", maximumFractionDigits: 2 }).format(d);
    if (d >= 1e6) return fmtNum(d / 1e6, 2) + " M";
    if (d >= 1e3) return fmtNum(d / 1e3, 2) + " k";
    return fmtNum(d, d < 1 ? 6 : 3);
  }
  function fmtDate(ts) {
    if (!ts) return "–";
    return new Intl.DateTimeFormat(S.lang === "fr" ? "fr-FR" : "en-GB", { dateStyle: "medium", timeStyle: "short" }).format(new Date(ts * 1000));
  }
  function ago(ts) {
    const d = Math.max(0, Math.floor(Date.now() / 1000 - ts));
    if (d < 10) return t("time.now");
    if (d < 60) return t("time.s", { n: d });
    if (d < 3600) return t("time.m", { n: Math.floor(d / 60) });
    if (d < 86400) return t("time.h", { n: Math.floor(d / 3600) });
    return t("time.d", { n: Math.floor(d / 86400) });
  }
  function until(ts) {
    const d = Math.max(0, ts - Math.floor(Date.now() / 1000));
    if (d < 60) return t("time.in", { t: d + " s" });
    if (d < 3600) return t("time.in", { t: Math.ceil(d / 60) + " min" });
    return t("time.in", { t: Math.floor(d / 3600) + " h " + Math.floor((d % 3600) / 60) + " min" });
  }
  function shortMid(s, n) { n = n || 10; return s && s.length > 2 * n + 1 ? s.slice(0, n) + "…" + s.slice(-n) : s || ""; }

  // ---------- DOM helper
  function h(tag, attrs) {
    const el = document.createElement(tag);
    if (attrs) for (const k in attrs) {
      const v = attrs[k];
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "text") el.textContent = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (let i = 2; i < arguments.length; i++) {
      const c = arguments[i];
      if (c === undefined || c === null || c === false) continue;
      if (Array.isArray(c)) c.forEach((x) => x && el.appendChild(typeof x === "string" ? document.createTextNode(x) : x));
      else el.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    }
    return el;
  }
  function icon(name, cls) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    if (cls) svg.setAttribute("class", cls);
    const use = document.createElementNS(ns, "use");
    use.setAttribute("href", "#i-" + name);
    svg.appendChild(use);
    return svg;
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
  function show(el, on) { (typeof el === "string" ? $(el) : el).classList.toggle("hidden", !on); }

  // ---------- API
  class ApiError extends Error {
    constructor(status, e) { super(e && e.message || "error"); this.status = status; this.code = e && e.code || "generic"; this.rpc = e && e.rpccode; }
  }
  async function api(method, path, body) {
    const opt = { method, headers: { "X-Veinium-Session": S.session || "" }, cache: "no-store", credentials: "omit" };
    if (body !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
    let res;
    try { res = await fetch(path, opt); } catch (e) { throw new ApiError(0, { code: "offline", message: "wallet server stopped" }); }
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (res.status === 401 && path !== "/api/session") { expired(); throw new ApiError(401, { code: "auth" }); }
    if (!res.ok) throw new ApiError(res.status, data && data.error);
    return data;
  }
  function errText(e) {
    if (!(e instanceof ApiError)) return t("err.generic", { m: String(e) });
    const k = "err." + e.code;
    if (DICT.en[k]) return t(k, { m: e.message });
    return t("err.generic", { m: e.message });
  }
  function formError(id, e) { const el = $(id); el.textContent = e ? errText(e) : ""; }

  // ---------- toasts / modal
  function toast(msg, kind) {
    const el = h("div", { class: "toast " + (kind || "ok") }, msg);
    $("toasts").appendChild(el);
    setTimeout(() => el.classList.add("out"), 3600);
    setTimeout(() => el.remove(), 4200);
  }
  function modal(content, opts) {
    const body = clear($("modal-body"));
    body.appendChild(content);
    $("modal").classList.toggle("wide", !!(opts && opts.wide));
    show("modal", true);
    const f = body.querySelector("input,button.btn-gold");
    if (f) setTimeout(() => f.focus(), 30);
  }
  function closeModal() { show("modal", false); clear($("modal-body")); S.pending = null; }
  async function copy(text) {
    try { await navigator.clipboard.writeText(text); toast(t("common.copied")); }
    catch (e) { toast(t("err.generic", { m: "clipboard" }), "err"); }
  }

  // ---------- session / boot
  function expired() {
    S.stopped = true;
    Object.values(S.timers).forEach(clearInterval);
    document.body.classList.remove("booting");
    document.body.classList.add("expired");
    qsa(".page").forEach((p) => p.classList.toggle("active", p.id === "page-expired"));
    show("node-banner", false);
  }
  async function boot() {
    let lang = null;
    try { lang = localStorage.getItem("vw.lang"); } catch (e) { /* ignore */ }
    S.lang = lang || ((navigator.language || "").toLowerCase().startsWith("fr") ? "fr" : "en");
    const params = new URLSearchParams(location.search);
    if (params.get("lang") === "fr" || params.get("lang") === "en") S.lang = params.get("lang");
    const launch = params.get("k");
    if (launch) {
      history.replaceState(null, "", "/" + location.hash); // the launch token must not stay in the address bar
      try {
        const r = await api("POST", "/api/session", { launch });
        S.session = r.session;
        try { localStorage.setItem("vw.session", S.session); } catch (e) { /* ignore */ }
      } catch (e) { /* fall back to a stored session of this launch */ }
    }
    if (!S.session) { try { S.session = localStorage.getItem("vw.session"); } catch (e) { /* ignore */ } }
    applyI18n();
    if (!S.session) { expired(); return; }
    bind();
    route();
    await pollState();
    document.body.classList.remove("booting");
    let n = 0;
    S.timers.state = setInterval(() => { n++; if (!document.hidden || n % 5 === 0) pollState(); }, 4000);
    S.timers.tick = setInterval(tick, 1000);
  }

  // ---------- routing
  const PAGES = ["overview", "send", "receive", "transactions", "security", "mining"];
  function route() {
    let p = (location.hash || "#overview").slice(1);
    if (!PAGES.includes(p)) p = "overview";
    S.page = p;
    qsa(".page").forEach((el) => el.classList.toggle("active", el.id === "page-" + p));
    qsa(".nav a").forEach((a) => a.classList.toggle("on", a.dataset.page === p));
    setTitle();
    refreshPage();
    window.scrollTo(0, 0);
  }
  function setTitle() { $("page-title").textContent = t("nav." + S.page); }
  function refreshPage() {
    if (!S.session || S.stopped) return;
    const f = { overview: loadOverview, send: loadSend, receive: loadReceive, transactions: loadTx, security: renderSecurity, mining: loadMining }[S.page];
    if (f) f();
  }

  // ---------- global state
  async function pollState() {
    if (S.stopped) return;
    try {
      const st = await api("GET", "/api/state");
      const prev = S.state;
      S.state = st;
      renderState();
      const blocks = st.chain ? st.chain.blocks : -1;
      const changed = !prev || prev.node_up !== st.node_up || blocks !== S.lastBlocks ||
        (prev.wallet && st.wallet && (prev.wallet.total !== st.wallet.total || prev.wallet.locked !== st.wallet.locked || prev.wallet.encrypted !== st.wallet.encrypted));
      S.lastBlocks = blocks;
      if (changed) refreshPage();
      if (S.page === "mining" && st.job) renderJob(st.job);
    } catch (e) {
      if (e.code === "offline") { $("sync-text").textContent = t("sync.offline"); }
    }
  }
  function renderState() {
    const st = S.state; if (!st) return;
    const nb = $("netbadge");
    nb.textContent = t("net." + st.network) || st.network.toUpperCase();
    nb.className = "netbadge net-" + st.network;
    $("foot-version").textContent = "Veinium Wallet " + (st.version || "") + (st.subversion ? " · " + st.subversion.replace(/\//g, "") : "");
    const pill = $("sync-pill");
    pill.className = "pill";
    if (!st.node_up) {
      pill.classList.add("bad"); $("sync-text").textContent = t("sync.offline");
      $("foot-node").textContent = t("sync.offline"); $("foot-height").textContent = "–";
    } else {
      const c = st.chain, pct = Math.min(1, c.progress);
      const synced = pct >= 0.9999 && !c.ibd;
      const peers = st.peers_in + st.peers_out;
      pill.classList.add(synced ? (peers || st.network === "regtest" ? "good" : "warn") : "warn");
      $("sync-text").textContent = synced ? (peers || st.network === "regtest" ? t("sync.synced") : t("sync.nopeer")) : t("sync.syncing", { p: fmtNum(pct * 100, 1) + " %" });
      $("foot-node").textContent = peers + " " + t("ov.peers").toLowerCase();
      $("foot-height").textContent = fmtNum(c.blocks);
    }
    // lock pill
    const w = st.wallet || {};
    const lp = $("lock-pill");
    show(lp, st.node_up && w.enabled);
    if (w.enabled) {
      lp.className = "pill pill-btn " + (!w.encrypted ? "warn" : w.locked ? "locked" : "good");
      clear(lp).appendChild(icon(w.encrypted && w.locked ? "lock" : "unlock"));
      lp.appendChild(h("span", { id: "lock-text" }, !w.encrypted ? t("lock.open") : w.locked ? t("lock.locked") : t("lock.unlocked", { t: until(w.unlocked_until) })));
    }
    // node banner
    const down = !st.node_up;
    show("node-banner", down);
    if (down) {
      const m = st.managed;
      let detail = t("node.down.text");
      if (st.node_error === "node_auth") detail = t("node.down.auth");
      else if (m && m.running) detail = t("node.down.starting");
      else if (m && m.error) detail = m.error;
      else if (!st.can_run_node) detail = t("node.down.nobin");
      $("node-banner-detail").textContent = detail;
      const canRun = st.can_run_node && !(m && m.running) && st.node_error !== "node_auth";
      show("runnode-btn", canRun);
      show("runnode-pref-wrap", st.can_run_node);
      $("runnode-pref").checked = !!st.run_node_pref;
    }
    if (S.page === "security") renderSecurity();
  }
  function tick() {
    const st = S.state;
    if (st && st.wallet && st.wallet.encrypted && !st.wallet.locked) {
      if (st.wallet.unlocked_until <= Date.now() / 1000) pollState();
      else { const el = $("lock-text"); if (el) el.textContent = t("lock.unlocked", { t: until(st.wallet.unlocked_until) }); }
    }
    if (S.page === "mining" && S.state && S.state.job && S.state.job.state === "running") renderJob(S.state.job);
  }

  // ---------- overview
  async function loadOverview() {
    const st = S.state;
    if (st && st.wallet) {
      const w = st.wallet;
      $("ov-total").textContent = w.enabled ? fmtAmt(w.total) : "–";
      $("ov-available").textContent = w.enabled ? fmtAmt(w.balance) : "–";
      $("ov-pending").textContent = w.enabled ? fmtAmt(w.unconfirmed) : "–";
      $("ov-immature").textContent = w.enabled ? fmtAmt(w.immature) : "–";
    }
    if (st && st.chain) {
      const c = st.chain, pct = Math.min(1, c.progress);
      $("ov-sync-pct").textContent = fmtNum(pct * 100, pct < 1 ? 2 : 0) + " %";
      $("ov-sync-bar").style.width = (pct * 100).toFixed(2) + "%";
      $("ov-sync-bar").classList.toggle("done", pct >= 0.9999);
      $("ov-blocks").textContent = t("ov.blocks", { b: fmtNum(c.blocks), t: fmtNum(c.target) });
      $("ov-tipage").textContent = c.tiptime ? t("ov.tipage", { age: ago(c.tiptime) }) : "";
      $("ov-height").textContent = fmtNum(c.blocks);
      $("ov-peers").textContent = t("ov.peers.v", { n: st.peers_in + st.peers_out, i: st.peers_in, o: st.peers_out });
      $("ov-final").textContent = c.lastfinal ? fmtNum(c.lastfinal) : "–";
      $("ov-mempool").textContent = t("ov.mempool.v", { n: fmtNum(st.mempool || 0) });
      $("ov-sub").textContent = st.network;
    } else {
      ["ov-sync-pct", "ov-blocks", "ov-height", "ov-peers", "ov-final", "ov-mempool"].forEach((id) => { $(id).textContent = "–"; });
      $("ov-sync-bar").style.width = "0";
    }
    if (!st || !st.node_up) { clear($("ov-algos")); clear($("ov-recent")); return; }
    try {
      const ov = await api("GET", "/api/overview");
      renderAlgos($("ov-algos"), ov.algos);
      renderRecent(ov.recent || []);
    } catch (e) { /* banner covers node errors */ }
  }
  function renderAlgos(root, algos) {
    clear(root);
    (algos || []).forEach((a) => {
      root.appendChild(h("div", { class: "algo algo-" + a.name },
        h("div", { class: "algo-id" }, h("span", { class: "algo-mark" }), h("b", null, algoName(a.name)),
          h("span", { class: "fam fam-" + a.family }, t("fam." + a.family))),
        h("div", { class: "algo-stats" },
          h("div", null, h("span", { class: "k" }, t("ov.diff")), h("span", { class: "v" }, fmtDiff(a.difficulty))),
          h("div", null, h("span", { class: "k" }, t("ov.reward")), h("span", { class: "v gold" }, fmtRound(a.reward, 4) + " VNM")),
          h("div", null, h("span", { class: "k" }, t("ov.hash")), h("span", { class: "v" }, fmtHash(a.networkhashps)))),
        a.direct ? null : h("div", { class: "algo-note" }, t("algo.merged"))));
    });
  }
  function algoName(n) { return { sha256d: "SHA-256d", scrypt: "Scrypt", kawpow: "KawPow" }[n] || n; }
  function txIcon(cat) { return cat === "send" ? "out" : cat === "receive" ? "in" : "gem"; }
  function txStatus(it) {
    if (it.category === "orphan") return t("cat.orphan");
    if (!it.confirmations) return t("st.unconfirmed");
    return it.confirmations >= 6 ? t("st.confirmed") : t("st.conf", { n: it.confirmations });
  }
  function renderRecent(items) {
    const root = clear($("ov-recent"));
    if (!items.length) { root.appendChild(h("div", { class: "empty" }, t("ov.norecent"))); return; }
    items.slice(0, 6).forEach((it) => {
      const neg = it.amount[0] === "-";
      root.appendChild(h("button", { class: "txrow", type: "button", onclick: () => openTx(it.txid) },
        h("span", { class: "txic cat-" + it.category }, icon(txIcon(it.category))),
        h("span", { class: "txmain" }, h("b", null, t("cat." + it.category)), h("span", { class: "muted small" }, it.label || shortMid(it.address, 8))),
        h("span", { class: "txamt " + (neg ? "neg" : "pos") }, fmtAmt(it.amount, { sign: true })),
        h("span", { class: "txwhen muted small" }, it.confirmations ? ago(it.time) : t("st.unconfirmed"))));
    });
  }

  // ---------- send
  let addrTimer = null, feeTimer = null;
  function loadSend() {
    const w = S.state && S.state.wallet;
    $("send-available").textContent = w && w.enabled ? fmtAmt(w.balance) : "–";
    updateFee();
  }
  function checkAddr() {
    clearTimeout(addrTimer);
    const a = $("send-addr").value.trim();
    const st = $("send-addr-state"), hint = $("send-addr-hint");
    st.className = "addr-state"; hint.textContent = "";
    if (!a) return;
    addrTimer = setTimeout(async () => {
      try {
        const r = await api("POST", "/api/validate", { address: a });
        if ($("send-addr").value.trim() !== a) return;
        st.className = "addr-state " + (r.isvalid ? "ok" : "bad");
        hint.textContent = r.isvalid ? (r.ismine ? t("send.addr.mine") : t("send.addr.valid")) + (r.label ? " · " + r.label : "") : t("send.addr.invalid");
        hint.className = "hint " + (r.isvalid ? "ok" : "bad");
      } catch (e) { hint.textContent = errText(e); }
    }, 250);
  }
  function updateFee() {
    clearTimeout(feeTimer);
    feeTimer = setTimeout(async () => {
      if (!S.state || !S.state.node_up) return;
      try {
        const amt = $("send-amount").value.trim();
        const f = await api("GET", "/api/fee" + (amt ? "?amount=" + encodeURIComponent(amt) : ""));
        $("send-fee").textContent = t("send.fee.v", { fee: fmtAmt(f.estimate || estimateFee(f.paytxfee), { minDec: 5 }) });
        $("send-amount-hint").textContent = f.insufficient ? t("err.insufficient_funds", { m: fmtAmt(f.spendable) + " VNM" }) : "";
        $("send-amount-hint").className = "hint " + (f.insufficient ? "bad" : "");
        $("send-fee-detail").textContent = t("send.fee.detail", { rate: fmtAmt(f.paytxfee, { minDec: 5 }), net: fmtAmt(f["2"], { minDec: 5 }) });
      } catch (e) { $("send-fee").textContent = "–"; }
    }, 200);
  }
  // typical one-input payment: (10 + 149 + 2*34) bytes at the wallet rate, minimum 1000 sat
  function estimateFee(rate) {
    const sat = Math.max(1000, Math.floor(Math.round(parseFloat(rate) * 1e8) * 227 / 1000));
    return (sat / 1e8).toFixed(8);
  }
  async function sendMax() {
    try {
      const r = await api("GET", "/api/send/max");
      let v = r.amount.replace(/0+$/, "").replace(/\.$/, "");
      if (S.lang === "fr") v = v.replace(".", ",");
      $("send-amount").value = v;
      $("send-fee").textContent = t("send.fee.v", { fee: fmtAmt(r.fee, { minDec: 5 }) });
    } catch (e) { formError("send-error", e); }
  }
  async function reviewSend(ev) {
    ev.preventDefault();
    formError("send-error", null);
    const btn = $("send-review"); btn.disabled = true;
    try {
      const p = await api("POST", "/api/send/prepare", { address: $("send-addr").value.trim(), amount: $("send-amount").value.trim() });
      S.pending = p;
      confirmModal(p);
    } catch (e) { formError("send-error", e); }
    finally { btn.disabled = false; }
  }
  function confirmModal(p) {
    const pass = h("input", { type: "password", id: "confirm-pass", autocomplete: "current-password", maxlength: "1024" });
    const err = h("div", { class: "form-error" });
    const go = h("button", { class: "btn btn-gold", type: "submit" }, t("send.confirm.btn"));
    const form = h("form", { class: "confirm", autocomplete: "off" },
      h("div", { class: "modal-crest" }, icon("send")),
      h("h2", null, t("send.confirm.title")),
      h("div", { class: "netline" }, h("span", { class: "muted" }, t("send.confirm.net")), h("span", { class: "netbadge net-" + S.state.network }, t("net." + S.state.network))),
      h("dl", { class: "kv kv-big" },
        h("dt", null, t("send.confirm.to")), h("dd", { class: "mono break" }, p.address, p.label ? h("div", { class: "muted small" }, p.label) : null),
        h("dt", null, t("send.confirm.amount")), h("dd", { class: "gold" }, fmtAmt(p.amount) + " VNM"),
        h("dt", null, t("send.confirm.fee")), h("dd", null, fmtAmt(p.fee, { minDec: 5 }) + " VNM"),
        h("dt", { class: "total" }, t("send.confirm.total")), h("dd", { class: "total metal-text" }, fmtAmt(p.total) + " VNM")),
      p.ismine ? h("p", { class: "note" }, t("send.confirm.self")) : null,
      p.needs_unlock ? h("label", { class: "field" }, h("span", { class: "field-label" }, t("send.confirm.unlock")), pass) : null,
      h("p", { class: "muted small" }, t("send.expires")),
      err,
      h("div", { class: "form-actions" }, go, h("button", { class: "btn btn-plat", type: "button", onclick: closeModal }, t("send.confirm.cancel"))));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      go.disabled = true; err.textContent = "";
      try {
        const r = await api("POST", "/api/send/confirm", { id: p.id, passphrase: p.needs_unlock ? pass.value : "" });
        pass.value = "";
        closeModal();
        S.sentTxid = r.txid;
        $("send-txid").textContent = r.txid;
        show("send-result", true);
        $("send-addr").value = ""; $("send-amount").value = ""; $("send-addr-hint").textContent = ""; $("send-addr-state").className = "addr-state";
        toast(t("send.done"));
        pollState();
      } catch (e) {
        err.textContent = errText(e);
        if (e.code === "confirmation_expired") setTimeout(closeModal, 1800);
        else if (e.code === "wrong_passphrase") { go.disabled = false; pass.select(); }
        else go.disabled = true; // the confirmation was used: review the payment again
      }
    });
    modal(form);
  }

  // ---------- receive
  let qrTimer = null;
  async function loadReceive() {
    try {
      const r = await api("GET", "/api/addresses");
      const list = r.addresses || [];
      const body = clear(qsa("#recv-table tbody")[0]);
      $("recv-count").textContent = t("recv.count", { n: list.length });
      if (!list.length) body.appendChild(h("tr", null, h("td", { colspan: "5", class: "empty" }, t("recv.empty"))));
      list.forEach((a) => body.appendChild(addrRow(a)));
      if (!S.recv.address && list.length) selectAddr(list[0].address, list[0].label);
      else if (S.recv.address) renderQR();
    } catch (e) { /* banner */ }
  }
  function addrRow(a) {
    const lab = h("span", { class: a.label ? "" : "muted" }, a.label || t("recv.nolabel"));
    const cell = h("td", { class: "label-cell" }, lab);
    const edit = h("button", { class: "icon-btn sm", type: "button", title: t("recv.edit"), onclick: () => editLabel(cell, a) }, icon("edit"));
    return h("tr", { class: S.recv.address === a.address ? "sel" : "" },
      cell,
      h("td", { class: "mono" }, h("span", { class: "addr-cell" }, a.address)),
      h("td", { class: "num" }, fmtAmt(a.received)),
      h("td", { class: "num" }, isZero(a.balance) ? h("span", { class: "muted" }, "0") : h("b", { class: "gold" }, fmtAmt(a.balance))),
      h("td", { class: "actions" }, edit,
        h("button", { class: "icon-btn sm", type: "button", title: t("recv.show"), onclick: () => { selectAddr(a.address, a.label); window.scrollTo({ top: 0, behavior: "smooth" }); } }, icon("qr")),
        h("button", { class: "icon-btn sm", type: "button", title: t("common.copy"), onclick: () => copy(a.address) }, icon("copy"))));
  }
  function editLabel(cell, a) {
    const inp = h("input", { value: a.label || "", maxlength: "64", class: "inline-input" });
    const save = async () => {
      try { await api("POST", "/api/label", { address: a.address, label: inp.value }); toast(t("recv.labelsaved")); loadReceive(); }
      catch (e) { toast(errText(e), "err"); }
    };
    inp.addEventListener("keydown", (ev) => { if (ev.key === "Enter") save(); if (ev.key === "Escape") loadReceive(); });
    clear(cell).appendChild(h("div", { class: "inline-edit" }, inp, h("button", { class: "mini-btn", type: "button", onclick: save }, t("recv.save"))));
    inp.focus(); inp.select();
  }
  function selectAddr(addr, label) {
    S.recv.address = addr; S.recv.label = label || "";
    $("recv-address").textContent = addr;
    $("recv-label-show").textContent = label || t("recv.your");
    qsa("#recv-table tbody tr").forEach((tr) => tr.classList.toggle("sel", tr.querySelector(".addr-cell") && tr.querySelector(".addr-cell").textContent === addr));
    renderQR();
  }
  function renderQR() {
    clearTimeout(qrTimer);
    qrTimer = setTimeout(async () => {
      if (!S.recv.address) return;
      const q = new URLSearchParams({ address: S.recv.address });
      const amt = $("recv-amount").value.trim();
      if (amt) q.set("amount", amt);
      if (S.recv.label) q.set("label", S.recv.label);
      try {
        const r = await api("GET", "/api/qr?" + q.toString());
        $("recv-qr").src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(r.svg);
        $("recv-qr").dataset.uri = r.uri;
        show("recv-qr", true); show("recv-qr-empty", false);
        $("recv-amount").classList.remove("bad");
      } catch (e) { if (e.code === "invalid_amount") $("recv-amount").classList.add("bad"); }
    }, 180);
  }
  async function newAddress(ev) {
    ev.preventDefault();
    formError("recv-error", null);
    try {
      const r = await api("POST", "/api/addresses", { label: $("recv-new-label").value });
      $("recv-new-label").value = "";
      toast(t("recv.created"));
      selectAddr(r.address, r.label);
      loadReceive();
    } catch (e) { formError("recv-error", e); }
  }

  // ---------- transactions
  async function loadTx() {
    const q = new URLSearchParams({ count: S.tx.count, skip: S.tx.skip, category: S.tx.filter, q: S.tx.q });
    try {
      const r = await api("GET", "/api/transactions?" + q.toString());
      S.tx.more = r.more;
      const body = clear(qsa("#tx-table tbody")[0]);
      show("tx-empty", !r.items.length && S.tx.skip === 0);
      r.items.forEach((it) => {
        const neg = it.amount[0] === "-";
        body.appendChild(h("tr", { tabindex: "0", onclick: () => openTx(it.txid), onkeydown: (ev) => { if (ev.key === "Enter") openTx(it.txid); } },
          h("td", { class: "nowrap" }, fmtDate(it.time)),
          h("td", null, h("span", { class: "type cat-" + it.category }, icon(txIcon(it.category)), t("cat." + it.category))),
          h("td", null, it.label ? h("b", null, it.label) : null, h("span", { class: "mono small " + (it.label ? "muted sub" : "") }, shortMid(it.address, 12))),
          h("td", { class: "num amt " + (neg ? "neg" : "pos") }, fmtAmt(it.amount, { sign: true })),
          h("td", { class: "num" }, h("span", { class: "status " + (it.confirmations ? (it.confirmations >= 6 ? "ok" : "mid") : "wait") }, txStatus(it)))));
      });
      $("tx-prev").disabled = S.tx.skip === 0;
      $("tx-next").disabled = !r.more;
      $("tx-page").textContent = t("tx.page", { n: Math.floor(S.tx.skip / S.tx.count) + 1 });
    } catch (e) { /* banner */ }
  }
  async function openTx(txid) {
    try {
      const d = await api("GET", "/api/transactions/" + txid);
      const neg = d.amount[0] === "-";
      const det = h("div", { class: "movements" });
      (d.details || []).forEach((m) => det.appendChild(h("div", { class: "mv" },
        h("span", { class: "type cat-" + m.category }, icon(txIcon(m.category)), t("cat." + m.category)),
        h("span", { class: "mono small break" }, m.address, m.label ? h("span", { class: "muted" }, " · " + m.label) : null),
        h("span", { class: "num " + (m.amount[0] === "-" ? "neg" : "pos") }, fmtAmt(m.amount, { sign: true })))));
      const raw = h("details", { class: "raw" }, h("summary", null, t("tx.d.raw")), h("div", { class: "mono tiny break" }, d.hex));
      const node = h("div", { class: "txd" },
        h("div", { class: "modal-crest" }, icon(neg ? "out" : d.generated ? "gem" : "in")),
        h("h2", null, t("tx.detail")),
        h("div", { class: "txd-amt " + (neg ? "neg" : "pos") }, fmtAmt(d.amount, { sign: true }), h("span", { class: "unit" }, " VNM")),
        h("dl", { class: "kv" },
          h("dt", null, t("tx.d.status")), h("dd", null, d.confirmations > 0 ? t("tx.d.conf", { n: fmtNum(d.confirmations) }) : t("st.unconfirmed")),
          h("dt", null, t("tx.d.date")), h("dd", null, fmtDate(d.time)),
          d.fee ? h("dt", null, t("tx.d.fee")) : null, d.fee ? h("dd", null, fmtAmt(d.fee, { minDec: 5 }) + " VNM") : null,
          d.blockheight ? h("dt", null, t("tx.d.block")) : null, d.blockheight ? h("dd", { class: "mono small" }, fmtNum(d.blockheight) + " · " + shortMid(d.blockhash, 10)) : null,
          h("dt", null, t("tx.d.size")), h("dd", null, t("tx.d.bytes", { n: fmtNum(d.size) })),
          h("dt", null, t("tx.d.txid")), h("dd", { class: "mono small break" }, d.txid, " ", h("button", { class: "icon-btn sm", type: "button", title: t("common.copy"), onclick: () => copy(d.txid) }, icon("copy")))),
        d.generated ? h("p", { class: "note" }, t("tx.d.coinbase")) : null,
        h("h3", null, t("tx.d.outputs")), det, raw);
      modal(node, { wide: true });
    } catch (e) { toast(errText(e), "err"); }
  }

  // ---------- security
  function renderSecurity() {
    const w = S.state && S.state.wallet;
    if (!w || !w.enabled) return;
    const seal = $("sec-seal");
    seal.className = "sec-seal " + (!w.encrypted ? "open" : w.locked ? "locked" : "unlocked");
    $("sec-title").textContent = !w.encrypted ? t("sec.s.open") : w.locked ? t("sec.s.locked") : t("sec.s.unlocked");
    $("sec-detail").textContent = !w.encrypted ? t("sec.s.open.d") : w.locked ? t("sec.s.locked.d") : t("sec.s.unlocked.d", { t: until(w.unlocked_until) });
    show("enc-form", !w.encrypted);
    show("unlock-form", w.encrypted);
    show("change-card", w.encrypted);
    show("unlock-btn", w.encrypted && w.locked);
    show("lock-btn", w.encrypted && !w.locked);
    qsa("#unlock-form .field").forEach((f) => show(f, w.locked));
    show("backup-browse", !!S.state.save_dialog);
  }
  function strength(p) {
    if (p.length < 8) return 0;
    let classes = 0;
    [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].forEach((r) => { if (r.test(p)) classes++; });
    const words = p.trim().split(/\s+/).length;
    let s = p.length >= 20 || words >= 4 ? 3 : p.length >= 12 ? 2 : 1;
    if (classes >= 3) s++;
    return Math.min(4, s);
  }
  function showStrength() {
    const s = strength($("enc-pass").value), el = $("enc-strength");
    el.className = "s" + s;
    el.style.width = ($("enc-pass").value ? (s + 1) * 20 : 0) + "%";
    el.textContent = $("enc-pass").value ? t("sec.strength." + s) : "";
  }
  async function encrypt(ev) {
    ev.preventDefault();
    formError("enc-error", null);
    const p1 = $("enc-pass").value, p2 = $("enc-pass2").value;
    if (p1 !== p2) { $("enc-error").textContent = t("sec.mismatch"); return; }
    if (!$("enc-ack").checked) { $("enc-error").textContent = t("sec.ack"); return; }
    try {
      await api("POST", "/api/security/encrypt", { passphrase: p1 });
      $("enc-pass").value = $("enc-pass2").value = ""; $("enc-ack").checked = false; showStrength();
      toast(t("sec.encrypted"));
      await pollState(); renderSecurity();
    } catch (e) { formError("enc-error", e); }
  }
  async function unlock(ev) {
    ev.preventDefault();
    formError("unlock-error", null);
    try {
      await api("POST", "/api/security/unlock", { passphrase: $("unlock-pass").value, timeout: parseInt($("unlock-time").value, 10) });
      $("unlock-pass").value = "";
      toast(t("sec.unlocked"));
      await pollState(); renderSecurity();
    } catch (e) { formError("unlock-error", e); }
  }
  async function lockNow() {
    try { await api("POST", "/api/security/lock", {}); toast(t("sec.locked")); await pollState(); renderSecurity(); }
    catch (e) { formError("unlock-error", e); }
  }
  async function changePass(ev) {
    ev.preventDefault();
    formError("change-error", null);
    if ($("chg-new").value !== $("chg-new2").value) { $("change-error").textContent = t("sec.mismatch"); return; }
    try {
      await api("POST", "/api/security/change", { old: $("chg-old").value, new: $("chg-new").value });
      $("chg-old").value = $("chg-new").value = $("chg-new2").value = "";
      toast(t("sec.changed"));
    } catch (e) { formError("change-error", e); }
  }
  async function backup(ev, overwrite) {
    if (ev) ev.preventDefault();
    formError("backup-error", null); $("backup-ok").textContent = "";
    try {
      const r = await api("POST", "/api/security/backup", { path: $("backup-path").value.trim(), overwrite: !!overwrite });
      $("backup-ok").textContent = t("sec.backup.ok", { p: r.path });
    } catch (e) {
      if (e.code === "file_exists") {
        const yes = h("button", { class: "btn btn-gold", type: "button", onclick: () => { closeModal(); backup(null, true); } }, t("sec.replace"));
        modal(h("div", null, h("div", { class: "modal-crest" }, icon("folder")), h("h2", null, t("sec.backup")),
          h("p", { class: "break" }, t("sec.backup.exists", { p: e.message })),
          h("div", { class: "form-actions" }, yes, h("button", { class: "btn btn-plat", type: "button", onclick: closeModal }, t("common.cancel")))));
        return;
      }
      formError("backup-error", e);
    }
  }
  async function browse() {
    try {
      const r = await api("POST", "/api/security/browse", {});
      if (r.path) { $("backup-path").value = r.path; backup(null, true); }
    } catch (e) { formError("backup-error", e); }
  }

  // ---------- mining
  async function loadMining() {
    try {
      const m = await api("GET", "/api/mining");
      const body = clear(qsa("#mine-table tbody")[0]);
      (m.algos || []).forEach((a) => body.appendChild(h("tr", null,
        h("td", { class: "nowrap" }, h("span", { class: "algo-dot algo-" + a.name }), h("b", null, algoName(a.name)), a.direct ? null : h("div", { class: "muted small sub-note" }, t("algo.merged"))),
        h("td", null, h("span", { class: "fam fam-" + a.family }, t("fam." + a.family))),
        h("td", { class: "num" }, fmtDiff(a.difficulty)),
        h("td", { class: "num gold" }, fmtRound(a.reward, 4) + " VNM"),
        h("td", { class: "num" }, fmtHash(a.networkhashps)))));
      $("mine-sub").textContent = t("mine.blocks", { h: fmtNum(m.blocks), c: m.chainid });
      const badge = $("mine-badge");
      badge.textContent = t("net." + m.chain); badge.className = "netbadge small-badge net-" + m.chain;
      show("mine-off", !m.can_mine); show("mine-on", m.can_mine);
      $("mine-addr").textContent = m.address ? t("mine.addr", { a: m.address }) : "";
      if (m.job) renderJob(m.job);
    } catch (e) { /* banner */ }
  }
  function renderJob(j) {
    const el = $("mine-job");
    show(el, true);
    el.className = "job " + j.state;
    clear(el);
    if (j.state === "running") {
      const s = Math.max(0, Math.floor(Date.now() / 1000 - j.started));
      el.appendChild(h("span", { class: "spinner" }));
      el.appendChild(h("span", null, t("mine.running", { a: j.algo === "auto" ? "" : algoName(j.algo), s: s + " s" }).replace("  ", " ")));
      $("mine-btn").disabled = true;
    } else if (j.state === "done") {
      el.appendChild(icon("gem"));
      el.appendChild(h("span", null, t("mine.done", { h: fmtNum(j.height) }), h("span", { class: "mono small muted" }, " " + shortMid(j.hash, 12))));
      $("mine-btn").disabled = false;
    } else {
      el.appendChild(h("span", null, t("mine.error", { e: j.error })));
      $("mine-btn").disabled = false;
    }
  }
  async function mine() {
    $("mine-btn").disabled = true;
    try {
      const r = await api("POST", "/api/mining/generate", { algo: S.mineAlgo });
      if (S.state) S.state.job = r.job;
      renderJob(r.job);
      loadMining();
    } catch (e) { toast(errText(e), "err"); $("mine-btn").disabled = false; }
  }

  // ---------- node / quit
  async function runNode() {
    $("runnode-btn").disabled = true;
    try {
      await api("POST", "/api/prefs", { runnode: $("runnode-pref").checked });
      await api("POST", "/api/node/start", {});
      toast(t("node.started"));
    } catch (e) { toast(errText(e), "err"); }
    finally { $("runnode-btn").disabled = false; pollState(); }
  }
  function quit() {
    const managed = S.state && S.state.managed && S.state.managed.running;
    modal(h("div", null, h("div", { class: "modal-crest" }, icon("power")), h("h2", null, t("quit.title")),
      h("p", null, t("quit.text")), managed ? h("p", { class: "note" }, t("quit.node")) : null,
      h("div", { class: "form-actions" },
        h("button", { class: "btn btn-gold", type: "button", onclick: async () => {
          try { await api("POST", "/api/quit", {}); } catch (e) { /* stopping */ }
          closeModal(); expired();
          $("page-expired").querySelector("h2").textContent = t("quit.bye");
          $("page-expired").querySelector("p").textContent = "";
          try { localStorage.removeItem("vw.session"); } catch (e) { /* ignore */ }
        } }, t("quit.btn")),
        h("button", { class: "btn btn-plat", type: "button", onclick: closeModal }, t("common.cancel")))));
  }

  // ---------- events
  function bind() {
    window.addEventListener("hashchange", route);
    qsa(".lang button").forEach((b) => b.addEventListener("click", () => setLang(b.dataset.lang)));
    $("quit-btn").addEventListener("click", quit);
    $("lock-pill").addEventListener("click", () => { location.hash = "#security"; });
    $("modal-close").addEventListener("click", closeModal);
    $("modal").addEventListener("click", (ev) => { if (ev.target === $("modal")) closeModal(); });
    document.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && !$("modal").classList.contains("hidden")) closeModal(); });
    $("runnode-btn").addEventListener("click", runNode);
    $("runnode-pref").addEventListener("change", () => api("POST", "/api/prefs", { runnode: $("runnode-pref").checked }).catch(() => {}));
    // send
    $("send-addr").addEventListener("input", checkAddr);
    $("send-amount").addEventListener("input", () => { $("send-amount-hint").textContent = ""; updateFee(); });
    $("send-max").addEventListener("click", sendMax);
    $("send-form").addEventListener("submit", reviewSend);
    $("send-copy-txid").addEventListener("click", () => copy(S.sentTxid));
    $("send-view-tx").addEventListener("click", () => openTx(S.sentTxid));
    // receive
    $("recv-form").addEventListener("submit", newAddress);
    $("recv-copy").addEventListener("click", () => S.recv.address && copy(S.recv.address));
    $("recv-copy-uri").addEventListener("click", () => { const u = $("recv-qr").dataset.uri; if (u) copy(u); });
    $("recv-amount").addEventListener("input", renderQR);
    // transactions
    qsa("#tx-filters button").forEach((b) => b.addEventListener("click", () => {
      qsa("#tx-filters button").forEach((x) => x.classList.toggle("on", x === b));
      S.tx.filter = b.dataset.f; S.tx.skip = 0; loadTx();
    }));
    let st = null;
    $("tx-search").addEventListener("input", () => { clearTimeout(st); st = setTimeout(() => { S.tx.q = $("tx-search").value.trim(); S.tx.skip = 0; loadTx(); }, 300); });
    $("tx-prev").addEventListener("click", () => { S.tx.skip = Math.max(0, S.tx.skip - S.tx.count); loadTx(); });
    $("tx-next").addEventListener("click", () => { if (S.tx.more) { S.tx.skip += S.tx.count; loadTx(); } });
    // security
    $("enc-pass").addEventListener("input", showStrength);
    $("enc-form").addEventListener("submit", encrypt);
    $("unlock-form").addEventListener("submit", unlock);
    $("lock-btn").addEventListener("click", lockNow);
    $("change-form").addEventListener("submit", changePass);
    $("backup-form").addEventListener("submit", (ev) => backup(ev, false));
    $("backup-browse").addEventListener("click", browse);
    // mining
    qsa("#mine-algos button").forEach((b) => b.addEventListener("click", () => {
      qsa("#mine-algos button").forEach((x) => x.classList.toggle("on", x === b));
      S.mineAlgo = b.dataset.a;
    }));
    $("mine-btn").addEventListener("click", mine);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) pollState(); });
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
