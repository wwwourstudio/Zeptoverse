// Independent cross-check: ethers.js (not our code) builds and signs Zeptoverse's EIP-712 messages
// from the spec, writing vectors the Rust verifier must accept bit for bit.
//   node sdk/test/eth/make-vectors.mjs service/tests/eth-vectors.json
import { Wallet, TypedDataEncoder } from 'ethers';
import { writeFileSync } from 'node:fs';

const domain = { name: 'Zeptoverse', version: '1' };
const fp = 0x9c5a3256e37d5a722226c49bc87612c6n;
const fpHex = '0x' + fp.toString(16).padStart(32, '0');
const specs = [
  ['Transfer', ['payer', 'payee', 'amount', 'nonce'], 1],
  ['Cancel', ['id'], 2],
  ['Freeze', ['account', 'epoch'], 3],
  ['Release', ['account', 'epoch'], 4],
  ['Tick', ['time'], 5],
  ['Advise', ['account', 'extra', 'epoch'], 6],
];
const big = (2n ** 128n - 1n).toString();
const wallets = [1, 2, 3].map((i) => new Wallet('0x' + String(i).repeat(64)));
const out = [];
for (const [primary, names, tag] of specs) {
  for (const [w, values] of [[wallets[0], names.map((_, i) => String(111 + i))], [wallets[1], names.map(() => big)], [wallets[2], names.map(() => '0')]]) {
    const types = { [primary]: [{ name: 'deployment', type: 'bytes16' }, ...names.map((n) => ({ name: n, type: 'uint256' }))] };
    const message = { deployment: fpHex, ...Object.fromEntries(names.map((n, i) => [n, values[i]])) };
    const sig = await w.signTypedData(domain, types, message);
    out.push({
      msg: [String(tag), fp.toString(), ...values],
      address: w.address,                  // EIP-55 checksummed
      sig: sig.slice(2),
      digest: TypedDataEncoder.hash(domain, types, message).slice(2),
      typedData: { types: { EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }], ...types },
                   primaryType: primary, domain, message },
    });
  }
}
writeFileSync(process.argv[2], JSON.stringify(out, null, 1));
console.log(`${out.length} ethers.js-signed vectors written`);
