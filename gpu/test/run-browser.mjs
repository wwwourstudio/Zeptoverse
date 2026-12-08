// Runs test/gpu.html in headless Chrome on a real WebGPU device (SwiftShader's software Vulkan
// unless a GPU is present) and requires the page's own runtime verdict. No dependencies:
// Node 22's built-in WebSocket drives Chrome's DevTools protocol.
//   node gpu/test/run-browser.mjs
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const types = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.wgsl': 'text/plain' };
const server = createServer(async (req, res) => {
  const p = path.normalize(path.join(root, decodeURIComponent(new URL(req.url, 'http://x').pathname)));
  if (p !== root && !p.startsWith(root + path.sep)) { res.writeHead(403).end(); return; }
  try { const b = await readFile(p); res.writeHead(200, { 'content-type': types[path.extname(p)] ?? 'application/octet-stream' }).end(b); }
  catch { res.writeHead(404).end(); }
}).listen(0, '127.0.0.1');
await new Promise((r) => server.once('listening', r));
const port = server.address().port;

const chrome = spawn(process.env.CHROME ?? 'google-chrome', [
  '--headless=new', '--no-sandbox', '--disable-gpu-sandbox', '--remote-debugging-port=0',
  '--enable-unsafe-webgpu', '--enable-features=Vulkan', '--use-vulkan=swiftshader', '--use-webgpu-adapter=swiftshader',
  `--user-data-dir=/tmp/zvgpu-chrome-${process.pid}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
const fail = (m) => { console.error(m); chrome.kill(); server.close(); process.exit(1); };
setTimeout(() => fail('timed out'), 120000).unref();

const wsUrl = await new Promise((resolve) => {
  let buf = '';
  chrome.stderr.on('data', (d) => { buf += d; const m = buf.match(/DevTools listening on (ws:\S+)/); if (m) resolve(m[1]); });
});
const dbgPort = new URL(wsUrl).port;
const target = await (await fetch(`http://127.0.0.1:${dbgPort}/json/new?http://127.0.0.1:${port}/test/gpu.html`, { method: 'PUT' })).json();
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener('open', r, { once: true }));
let id = 0;
const call = (method, params = {}) => new Promise((resolve) => {
  const my = ++id;
  const on = (ev) => { const m = JSON.parse(ev.data); if (m.id === my) { ws.removeEventListener('message', on); resolve(m.result); } };
  ws.addEventListener('message', on);
  ws.send(JSON.stringify({ id: my, method, params }));
});
for (;;) {
  const r = await call('Runtime.evaluate', { expression: 'JSON.stringify(window.__zv ?? null)', returnByValue: true });
  const v = r?.result?.value && JSON.parse(r.result.value);
  if (v) {
    console.log(v.lines.join('\n'));
    chrome.kill(); server.close();
    process.exit(v.pass ? 0 : 1);
  }
  await new Promise((r) => setTimeout(r, 300));
}
