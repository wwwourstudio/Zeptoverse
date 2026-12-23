// Compiles Coinbase's Commerce Payments escrow (MIT) from a checkout of
// https://github.com/base/commerce-payments, plus our own contracts, into contracts.json.
//   node build.mjs <commerce-payments checkout>          write contracts.json
//   node build.mjs <commerce-payments checkout> --check  fail if contracts.json is out of date
// The checkout must be at COMMIT, with lib/solady and lib/spend-permissions (and its
// openzeppelin-contracts) submodules. Settings are the project's own "deploy" profile.
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import solc from 'solc';

const COMMIT = 'b748fdd7a830a655a19a530edcf2a94b9dc7d25f';
const root = process.argv[2];
const here = import.meta.dirname;
const at = execFileSync('git', ['-C', root, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
const dirty = execFileSync('git', ['-C', root, 'status', '--porcelain', 'src'], { encoding: 'utf8' }).trim();
if (at !== COMMIT || dirty) throw new Error(`need an unmodified commerce-payments at ${COMMIT}, got ${at} ${dirty}`);

const theirs = { 'src/AuthCaptureEscrow.sol': ['AuthCaptureEscrow'], 'src/collectors/ERC3009PaymentCollector.sol': ['ERC3009PaymentCollector'] };
const ours = { 'TestUsd.sol': ['TestUsd'], 'CheckoutHold.sol': ['CheckoutHold'], 'test/Hostile.sol': ['HostileUsd', 'SmartWallet', 'Multicall'] };
const want = { ...theirs, ...ours };
const input = {
  language: 'Solidity',
  sources: Object.fromEntries(Object.keys(want).map((f) => [f, { content: readFileSync(join(f in ours ? here : root, f), 'utf8') }])),
  settings: {
    evmVersion: 'cancun', viaIR: true, optimizer: { enabled: true, runs: 100000 },
    remappings: ['@openzeppelin/contracts/=lib/spend-permissions/lib/openzeppelin-contracts/contracts/', 'solady/=lib/solady/src/'],
    outputSelection: { '*': { '*': ['evm.bytecode.object', 'evm.methodIdentifiers'] } },
  },
};
const load = (p) => { try { return { contents: readFileSync(join(root, p), 'utf8') }; } catch { return { error: `${p} not found` }; } };
const out = JSON.parse(solc.compile(JSON.stringify(input), { import: load }));
const errors = (out.errors ?? []).filter((e) => e.severity === 'error');
if (errors.length) throw new Error(errors.map((e) => e.formattedMessage).join('\n'));
const contracts = Object.fromEntries(Object.entries(want).flatMap(([f, names]) => names.map((n) => {
  const c = out.contracts[f][n];
  return [n, { selectors: c.evm.methodIdentifiers, bytecode: c.evm.bytecode.object }];
})));
const text = JSON.stringify({ source: 'https://github.com/base/commerce-payments (MIT, Copyright (c) 2025 Coinbase)', commit: COMMIT, solc: solc.version(), contracts }, null, 1) + '\n';
const file = join(here, 'contracts.json');
if (process.argv[3] === '--check') {
  if (readFileSync(file, 'utf8') !== text) throw new Error('contracts.json is out of date');
  console.log('contracts.json matches the source');
} else {
  writeFileSync(file, text);
  console.log(`wrote ${file} (${text.length} bytes)`);
}
