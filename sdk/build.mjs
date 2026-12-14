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
const out = [
  '// Zeptoverse browser SDK. Do not edit; built from sdk/src by sdk/build.sh (reproducible: CI rebuilds and compares).',
  `// WebAssembly core sha256: ${createHash('sha256').update(wasm).digest('hex')}`,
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
