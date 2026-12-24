// Signs for the browser test as a Bitcoin wallet would (wallet.mjs), on a local port.
//   node serve.mjs PORT ALLOWED_ORIGIN
import { createServer } from 'node:http';
import { wallet } from './wallet.mjs';
const [port, origin] = process.argv.slice(2);
createServer(async (req, res) => {
  let body = '';
  for await (const chunk of req) body += chunk;
  const { secret, type, message, how } = JSON.parse(body);
  const w = wallet(secret, type);
  const signature = how === 'bip322' ? w.sign(message) : how === 'legacy' ? w.signLegacy(message) : how === 'cheat' ? w.sign(message + ' ') : undefined;
  res.writeHead(200, { 'content-type': 'application/json', 'access-control-allow-origin': origin });
  res.end(JSON.stringify({ address: w.address, signature }));
}).listen(Number(port), '127.0.0.1');
