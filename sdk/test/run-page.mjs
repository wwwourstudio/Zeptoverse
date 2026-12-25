// Opens a URL in headless Chrome (WebGPU enabled via SwiftShader) and waits for the page to set
// window.__zv = {pass, lines}. Prints the lines; exits 0 only if pass is true.
//   node sdk/test/run-page.mjs http://127.0.0.1:PORT/test.html
import { spawn } from 'node:child_process';
const url = process.argv[2];
const chrome = spawn(process.env.CHROME ?? 'google-chrome', [
  '--headless=new', '--no-sandbox', '--disable-gpu-sandbox', '--remote-debugging-port=0',
  ...(process.env.ZV_SPKI ? [`--ignore-certificate-errors-spki-list=${process.env.ZV_SPKI}`] : []),
  '--enable-unsafe-webgpu', '--enable-features=Vulkan', '--use-vulkan=swiftshader', '--use-webgpu-adapter=swiftshader',
  `--user-data-dir=/tmp/zv-page-${process.pid}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
const fail = (m) => { console.error(m); chrome.kill(); process.exit(1); };
let evalPartial = async () => '';
setTimeout(async () => { console.log(await evalPartial().catch(() => '')); fail('timed out'); }, 120000).unref();
const wsUrl = await new Promise((resolve) => {
  let buf = '';
  chrome.stderr.on('data', (d) => { buf += d; const m = buf.match(/DevTools listening on (ws:\S+)/); if (m) resolve(m[1]); });
});
const target = await (await fetch(`http://127.0.0.1:${new URL(wsUrl).port}/json/new?about:blank`, { method: 'PUT' })).json();
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener('open', r, { once: true }));
let id = 0;
const call = (method, params = {}) => new Promise((resolve) => {
  const my = ++id;
  const on = (ev) => { const m = JSON.parse(ev.data); if (m.id === my) { ws.removeEventListener('message', on);
    if (m.error) fail(`DevTools ${method} failed: ${JSON.stringify(m.error)}`); resolve(m.result); } };
  ws.addEventListener('message', on);
  ws.send(JSON.stringify({ id: my, method, params }));
});
// Passkeys: Chrome's own WebAuthn stack with a virtual platform authenticator (user present and
// verified), preloaded with the credentials in $ZV_PASSKEYS. The page then calls the real
// navigator.credentials API.
// $ZV_PASSKEYS=none starts with an empty one. The page can swap it (window.__zvDevice): one that
// can lock keys (prf), one that can't (no-prf), or one whose user doesn't pass (unverified).
let authenticatorId;
const device = async (hasPrf) => {
  if (authenticatorId) await call('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
  ({ authenticatorId } = await call('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true, hasPrf } }));
};
const setDevice = (mode) => (mode === 'unverified'
  ? call('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false }) : device(mode === 'prf'));
if (process.env.ZV_PASSKEYS) {
  const { readFileSync } = await import('node:fs');
  await call('WebAuthn.enable', { enableUI: false });
  await device(true);
  for (const c of process.env.ZV_PASSKEYS === 'none' ? [] : JSON.parse(readFileSync(process.env.ZV_PASSKEYS, 'utf8'))) {
    await call('WebAuthn.addCredential', { authenticatorId, credential: c });
  }
}
// Chrome's own view of the TLS key exchange for responses from $ZV_KX_URL (not the page's word).
const kxSeen = new Set();
if (process.env.ZV_KX_URL) {
  await call('Network.enable');
  ws.addEventListener('message', (ev) => {
    const m = JSON.parse(ev.data);
    if (m.method === 'Network.responseReceived' && m.params.response.url.startsWith(process.env.ZV_KX_URL)) {
      kxSeen.add(m.params.response.securityDetails?.keyExchangeGroup ?? m.params.response.securityDetails?.keyExchange ?? 'none');
    }
  });
}
await call('Page.navigate', { url });
evalPartial = async () => { const r = await call('Runtime.evaluate', { expression: "(window.__zvLines ?? []).join('\\n')", returnByValue: true }); return r?.result?.value ?? ''; };
for (;;) {
  const want = (await call('Runtime.evaluate', { expression: 'window.__zvDevice ?? null', returnByValue: true }))?.result?.value;
  if (want) { await setDevice(want); await call('Runtime.evaluate', { expression: 'window.__zvDevice = null' }); }
  const r = await call('Runtime.evaluate', { expression: 'JSON.stringify(window.__zv ?? null)', returnByValue: true });
  const v = r?.result?.value && JSON.parse(r.result.value);
  if (v) {
    let pass = v.pass;
    if (process.env.ZV_KX_URL) {
      const kx = [...kxSeen];
      const ok = kx.length > 0 && kx.every((g) => g === 'X25519MLKEM768');
      v.lines.push(`${ok ? '✅' : '❌'} Chrome's own security details for the ledger: key exchange ${kx.join(', ') || 'none seen'}`);
      pass &&= ok;
    }
    console.log(v.lines.join('\n')); chrome.kill(); process.exit(pass ? 0 : 1);
  }
  await new Promise((r) => setTimeout(r, 300));
}
