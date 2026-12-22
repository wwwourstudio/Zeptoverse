// Drives sdk/dist/verify.html, opened from disk (file://), in headless Chrome: picks files through
// its real file inputs (DevTools DOM.setFileInputFiles), clicks its buttons, reads what it shows.
//   node sdk/test/verify-page.mjs DIR     (DIR holds deployment.json and the logs; see sdk/test/e2e.sh)
// Each case names files in DIR and what the page must say. Exits 0 only if every case passes and
// the page made no network request at all.
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const dir = resolve(process.argv[2]);
const page = 'file://' + resolve(new URL('../dist/verify.html', import.meta.url).pathname);
const cases = JSON.parse(readFileSync(`${dir}/verify-cases.json`, 'utf8'));
const chrome = spawn(process.env.CHROME ?? 'google-chrome', ['--headless=new', '--no-sandbox', '--remote-debugging-port=0',
  `--user-data-dir=/tmp/zv-verify-${process.pid}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
const die = (m) => { console.error(m); chrome.kill(); process.exit(1); };
setTimeout(() => die('timed out'), 180000).unref();
const wsUrl = await new Promise((r) => { let b = ''; chrome.stderr.on('data', (d) => { b += d; const m = b.match(/DevTools listening on (ws:\S+)/); if (m) r(m[1]); }); });
const target = await (await fetch(`http://127.0.0.1:${new URL(wsUrl).port}/json/new?about:blank`, { method: 'PUT' })).json();
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener('open', r, { once: true }));
let id = 0;
const requests = [], errors = [];
ws.addEventListener('message', (ev) => {
  const m = JSON.parse(ev.data);
  if (m.method === 'Network.requestWillBeSent' && !m.params.request.url.startsWith('file:') && !m.params.request.url.startsWith('data:')) requests.push(m.params.request.url);
  if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description ?? m.params.exceptionDetails.text);
  if (m.method === 'Log.entryAdded' && m.params.entry.level === 'error') errors.push(m.params.entry.text);
});
const call = (method, params = {}) => new Promise((res) => {
  const my = ++id;
  const on = (ev) => { const m = JSON.parse(ev.data); if (m.id === my) { ws.removeEventListener('message', on); if (m.error) die(`${method}: ${JSON.stringify(m.error)}`); res(m.result); } };
  ws.addEventListener('message', on);
  ws.send(JSON.stringify({ id: my, method, params }));
});
const js = async (expression) => (await call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })).result.value;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
await call('Network.enable'); await call('Runtime.enable'); await call('Log.enable'); await call('Page.enable');

const setFiles = async (sel, names) => {
  const { root } = await call('DOM.getDocument');
  const { nodeId } = await call('DOM.querySelector', { nodeId: root.nodeId, selector: sel });
  await call('DOM.setFileInputFiles', { nodeId, files: names.map((n) => `${dir}/${n}`) });
};
const waitOut = async (box, before) => {
  for (let i = 0; i < 600; i++) {
    const v = await js(`(() => { const b = document.getElementById('${box}'); return b.hidden ? null : b.className + '|' + b.innerText; })()`);
    if (v && v !== before) return v;
    await sleep(100);
  }
  die(`no result in #${box}`);
};

let pass = true;
const ok = (name, cond, extra = '') => { console.log(`${cond ? '✅' : '❌'} ${name}${extra ? ' — ' + extra : ''}`); pass &&= !!cond; };

for (const c of cases) {
  await call('Page.navigate', { url: page });
  await sleep(300);
  for (let i = 0; i < 50 && !(await js("document.getElementById('ver').textContent")); i++) await sleep(100);
  await setFiles('#dep-file', [c.deployment ?? 'deployment.json']);
  const dep = await waitOut('dep-out');
  if (c.event) {
    await js(`(() => { const t = document.getElementById('ev'); t.value = ${JSON.stringify(c.event)}; t.dispatchEvent(new Event('input'));
      document.getElementById('ev-payer').value = ${JSON.stringify(c.payer ?? '')}; document.getElementById('ev-epoch').value = ${JSON.stringify(c.epoch ?? '')};
      document.getElementById('ev-go').click(); })()`);
    const out = await waitOut('ev-out');
    ok(c.name, out.startsWith(c.want) && (!c.says || out.includes(c.says)), out.split('\n').slice(0, 3).join(' / '));
    continue;
  }
  if (c.deployment && !c.files) { ok(c.name, dep.startsWith(c.want) && (!c.says || dep.includes(c.says)), dep.split('\n').slice(0, 2).join(' / ')); continue; }
  await setFiles('#log-files', c.files);
  if (c.checkpoints) await js(`document.getElementById('cps').value = ${JSON.stringify(c.checkpoints.join('\n'))}`);
  await js("document.getElementById('log-go').click()");
  const out = await waitOut('log-out');
  ok(c.name, out.startsWith(c.want) && (!c.says || out.includes(c.says)), out.split('\n').slice(0, 3).join(' / '));
}
// The CSP must stop the page from sending anything anywhere, even if its own code tried.
const blocked = await js(`fetch('http://127.0.0.1:9/x').then(() => 'sent', (e) => 'blocked: ' + e.message)`);
ok('the page cannot connect anywhere (its CSP forbids it)', blocked.startsWith('blocked'), blocked);
ok('the page made no network request', requests.length === 0, requests.join(' '));
const real = errors.filter((e) => !/Content Security Policy|127\.0\.0\.1:9|Failed to fetch/.test(e));
ok('no script errors', real.length === 0, real.join(' | '));
chrome.kill();
process.exit(pass ? 0 : 1);
