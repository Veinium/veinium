// Loads the WebAssembly signing engine (webwallet/wasm, Go) and exposes it as promises-free calls.
// Every veiniumCore function returns a JSON string {ok, result | error}; call() unwraps it.

let ready = null;

export function loadCore() {
  if (ready) return ready;
  ready = (async () => {
    for (let i = 0; i < 100 && typeof globalThis.Go !== 'function'; i++) {
      await new Promise((r) => setTimeout(r, 20)); // wasm_exec.js is a deferred classic script
    }
    if (typeof globalThis.Go !== 'function' || typeof WebAssembly !== 'object') {
      throw new Error('This browser cannot run the wallet (WebAssembly is unavailable).');
    }
    const go = new globalThis.Go();
    const started = new Promise((resolve) => { globalThis.onVeiniumCoreReady = resolve; });
    let inst;
    const resp = fetch('/wallet.wasm', { credentials: 'omit' });
    try {
      inst = await WebAssembly.instantiateStreaming(resp, go.importObject);
    } catch (e) { // wrong MIME type from a proxy: fall back to a buffer
      const buf = await (await fetch('/wallet.wasm', { credentials: 'omit' })).arrayBuffer();
      inst = await WebAssembly.instantiate(buf, go.importObject);
    }
    go.run(inst.instance); // never resolves: the Go program stays alive
    await started;
    if (!globalThis.veiniumCore) throw new Error('signing engine did not start');
    return globalThis.veiniumCore;
  })();
  return ready;
}

export function call(name, ...args) {
  const core = globalThis.veiniumCore;
  if (!core || typeof core[name] !== 'function') throw new Error('signing engine not loaded');
  const r = JSON.parse(core[name](...args));
  if (!r.ok) throw new Error(r.error);
  return r.result;
}

export const core = {
  newMnemonic: (words = 12) => call('newMnemonic', words),
  checkMnemonic: (m) => call('checkMnemonic', m),
  suggest: (p) => call('suggest', p),
  isWord: (w) => call('isWord', w),
  restore: (m, pass, net) => call('restore', m, pass, net),
  lock: () => call('lock'),
  isUnlocked: () => call('isUnlocked'),
  deriveAddresses: (chain, start, count) => call('deriveAddresses', chain, start, count),
  buildAndSign: (utxos, outputs, feeRate, changeAddr, changeIndex, sendMax) =>
    call('buildAndSign', JSON.stringify(utxos), JSON.stringify(outputs), feeRate, changeAddr, changeIndex, !!sendMax),
  validateAddress: (a, net) => call('validateAddress', a, net),
  parseAmount: (s) => call('parseAmount', s),
  formatAmount: (sat) => call('formatAmount', sat),
  feeFor: (nIn, nOut, rate) => call('feeFor', nIn, nOut, rate),
  summary: (utxos, feeRate) => call('summary', JSON.stringify(utxos), feeRate),
  qrSVG: (text) => call('qrSVG', text),
};
