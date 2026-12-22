// Builds sdk/dist/zeptoverse.js: one self-contained ES module (WebAssembly core, WGSL kernel,
// GPU module and SDK). Run sdk/build.sh, which builds the WebAssembly core reproducibly first.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
const here = new URL('.', import.meta.url).pathname;
const wasm = readFileSync(here + 'wasm/target/wasm32-unknown-unknown/release/zeptoverse_wasm.wasm');
const wgsl = readFileSync(here + '../gpu/kernels/matmul.wgsl', 'utf8');
const gpu = readFileSync(here + '../gpu/zv-gpu.js', 'utf8');
const sdk = readFileSync(here + 'src/sdk.js', 'utf8');
const imports = WebAssembly.Module.imports(new WebAssembly.Module(wasm));
if (imports.length) throw new Error('the WebAssembly core must have no imports, found: ' + JSON.stringify(imports));
const coreSha = createHash('sha256').update(wasm).digest('hex');
const out = [
  '// Zeptoverse browser SDK. Do not edit; built from sdk/src by sdk/build.sh (reproducible: CI rebuilds and compares).',
  `// WebAssembly core sha256: ${coreSha}`,
  `const ZV_WASM_SHA256 = ${JSON.stringify(coreSha)};`,
  `const ZV_WASM_B64 = ${JSON.stringify(wasm.toString('base64'))};`,
  `const ZV_WGSL = ${JSON.stringify(wgsl)};`,
  '// ---- gpu/zv-gpu.js ----',
  gpu,
  '// ---- sdk/src/sdk.js ----',
  sdk,
].join('\n');
mkdirSync(here + 'dist', { recursive: true });
writeFileSync(here + 'dist/zeptoverse.js', out);
console.log(`sdk/dist/zeptoverse.js: ${(out.length / 1024).toFixed(0)} KB (core ${(wasm.length / 1024).toFixed(0)} KB)`);

// The offline verify page: one HTML file holding the SDK and the page's code, so it works opened
// from disk with no network. Its Content-Security-Policy allows exactly this script and this
// style (by hash) and WebAssembly, and nothing else: no connections, no other scripts, no forms.
const page = readFileSync(here + 'src/verify.html', 'utf8');
// `</script` would end the inline tag early; `<\/script` means the same in JS strings and comments.
const script = (out + '\n' + readFileSync(here + 'src/verify.js', 'utf8')).replaceAll('</script', '<\\/script');
const style = readFileSync(here + 'src/verify.css', 'utf8');
if (script.includes('</script') || style.includes('</style')) throw new Error('inlined code must not close its own tag');
const b64 = (t) => createHash('sha256').update(t, 'utf8').digest('base64');
const csp = `default-src 'none'; script-src 'sha256-${b64(script)}' 'wasm-unsafe-eval'; style-src 'sha256-${b64(style)}'; img-src data:; form-action 'none'; base-uri 'none'`;
const html = page.replace('/*ZV_CSP*/', () => csp).replace('/*ZV_STYLE*/', () => style).replace('/*ZV_SCRIPT*/', () => script);
writeFileSync(here + 'dist/verify.html', html);
console.log(`sdk/dist/verify.html: ${(html.length / 1024).toFixed(0)} KB, sha256 ${createHash('sha256').update(html).digest('hex')}`);
