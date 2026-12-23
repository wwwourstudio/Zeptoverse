import { readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:https';
import type { AddressInfo } from 'node:net';
import { installSnap } from '@metamask/snaps-jest';
import { accountId, ledgerUrl, recipients } from '../src/check';

const env = (n: string) => process.env[n] ?? (() => { throw new Error(`${n} is not set: run test/run.sh`); })();
const THIEF = env('ZV_TEST_THIEF');
const OWNER = env('ZV_TEST_OWNER');
const OTHER = '0x00000000000000000000000000000000000000aa';

/** Everything a screen says, as one string. */
function words(node: unknown): string {
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  if (Array.isArray(node)) return node.map(words).join(' ');
  if (!node || typeof node !== 'object') return '';
  const { props } = node as { props?: Record<string, unknown> };
  return Object.entries(props ?? {}).filter(([k]) => k !== 'name').map(([, v]) => words(v)).join(' ');
}

/** A stand-in ledger over HTTPS that keeps every request it gets. */
type Answer = { status?: number; body?: string; headers?: Record<string, string>; hang?: boolean };
const seen: { method: string; url: string; headers: string; body: string }[] = [];
let answers: Record<string, Answer> = {};
let server: Server;
let fake = '';
beforeAll(async () => {
  const dir = env('ZV_TEST_DIR');
  server = createServer({ cert: readFileSync(`${dir}/tls.crt`), key: readFileSync(`${dir}/tls.key`) }, async (req, res) => {
    let body = '';
    for await (const c of req) body += c;
    seen.push({ method: req.method ?? '', url: req.url ?? '', headers: JSON.stringify(req.headers), body });
    const a = answers[req.url ?? ''] ?? { status: 404, body: '{"error":"unknown account"}' };
    if (a.hang) return;
    res.writeHead(a.status ?? 200, { 'content-type': 'application/json', ...a.headers });
    res.end(a.body ?? '{}');
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  fake = `https://localhost:${(server.address() as AddressInfo).port}`;
});
afterAll(() => { server.closeAllConnections(); server.close(); });
beforeEach(() => { seen.length = 0; answers = {}; });

const RECENT = '/v1/alerts?recent=1';
const hold = (o: object = {}) => ({ type: 'hold', id: '9', payer: '333', payee: '444', payeeAddress: THIEF, amount: '880000', reasons: ['this address has never held any money'], ...o });
const holds = (...h: object[]): Answer => ({ body: JSON.stringify({ holds: h }) });

/** Opens the Snap with this ledger already set, sends it a transaction, and returns what it shows. */
async function insight(ledger: string | null, tx: { to?: string; from?: string; data?: string }, account?: string) {
  const { onTransaction } = await installSnap({ options: { unencryptedState: ledger ? { ledger, ...(account ? { account } : {}) } : {} } });
  const r = await onTransaction({ from: OWNER, to: OTHER, ...tx } as never);
  const result = (r.response as { result?: { severity?: string } }).result;
  return { text: words(r.getInterface().content), critical: result?.severity === 'critical' };
}

describe('against a real Zeptoverse ledger', () => {
  it("shows DON'T TRUST, with the ledger's reasons, for an address it held a transfer to", async () => {
    const r = await insight(env('ZV_TEST_LEDGER'), { to: THIEF });
    expect(r.critical).toBe(true);
    expect(r.text).toContain("DON'T TRUST");
    expect(r.text).toMatch(/never held any money/i);
  });
  it('says nothing alarming about an address it never held anything to, and never calls it safe', async () => {
    const r = await insight(env('ZV_TEST_LEDGER'), { to: OTHER });
    expect(r.critical).toBe(false);
    expect(r.text).not.toContain("DON'T TRUST");
    expect(r.text).toMatch(/not proof/i);
  });
  it('reads the state of the account the user sets', async () => {
    const r = await insight(env('ZV_TEST_LEDGER'), { to: OTHER }, '333');
    expect(r.critical).toBe(false);
    expect(r.text).toMatch(/not proof/i);
  });
});

describe('what counts as going to an address', () => {
  const word = (a: string) => a.slice(2).toLowerCase().padStart(64, '0');
  const amount = '1'.padStart(64, '0');
  const TOKEN = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';
  it.each([
    ['in any letter case', { to: THIEF.toLowerCase() }],
    ['a token transfer', { to: TOKEN, data: `0xa9059cbb${word(THIEF)}${amount}` }],
    ['a token transferFrom', { to: TOKEN, data: `0x23b872dd${word(OWNER)}${word(THIEF)}${amount}` }],
    ['a token approval', { to: TOKEN, data: `0x095ea7b3${word(THIEF)}${amount}` }],
  ])('%s', async (_, tx) => {
    answers[RECENT] = holds(hold());
    expect((await insight(fake, tx)).critical).toBe(true);
  });
  it('a contract creation, or data too short to hold an address, goes to no one new', () => {
    expect(recipients({ data: '0x6000' })).toEqual([]);
    expect(recipients({ to: TOKEN, data: '0xa9059cbb00' })).toEqual([TOKEN]);
    // The one paying in a transferFrom isn't who gets the money.
    expect(recipients({ to: TOKEN, data: `0x23b872dd${word(THIEF)}${word(OTHER)}${amount}` })).toEqual([TOKEN, OTHER]);
  });
});

describe("the user's own account", () => {
  const id = env('ZV_TEST_OWNER_ID');
  const queued = (o: object = {}) => ({ id: '7', payer: id, payee: accountId(THIEF), amount: '5', held: true, heldUntil: '900', ...o });
  it('finds the id a wallet address opens, as zv does', () => expect(accountId(OWNER)).toBe(id));
  it("a transfer of the user's own on hold to that address is reason enough", async () => {
    answers[RECENT] = holds();
    answers[`/v1/accounts/${id}`] = { body: JSON.stringify({ id, frozen: false, queue: [queued()] }) };
    const r = await insight(fake, { to: THIEF });
    expect(r.critical).toBe(true);
    expect(r.text).toContain("DON'T TRUST");
    expect(r.text).toMatch(/your own transfer 7/i);
  });
  it('a queued transfer that is not held is not', async () => {
    answers[RECENT] = holds();
    answers[`/v1/accounts/${id}`] = { body: JSON.stringify({ id, frozen: false, queue: [queued({ held: false })] }) };
    expect((await insight(fake, { to: THIEF })).critical).toBe(false);
  });
  it('a frozen account is reported', async () => {
    answers[RECENT] = holds();
    answers[`/v1/accounts/${id}`] = { body: JSON.stringify({ id, frozen: true, queue: [] }) };
    expect((await insight(fake, {})).text).toMatch(/your ledger account is frozen/i);
  });
});

describe('what leaves the wallet', () => {
  it('two plain reads: no body, no cookies, and never who is being paid or how much', async () => {
    answers[RECENT] = holds(hold());
    await insight(fake, { to: THIEF, data: `0xa9059cbb${OTHER.slice(2).padStart(64, '0')}${'7b'.padStart(64, '0')}` });
    expect(seen.map((r) => `${r.method} ${r.url}`).sort()).toEqual([`GET /v1/accounts/${accountId(OWNER)}`, `GET ${RECENT}`]);
    for (const r of seen) {
      expect(r.body).toBe('');
      const all = JSON.stringify(r).toLowerCase();
      for (const secret of [THIEF, OTHER, OWNER, accountId(THIEF), accountId(OTHER)]) expect(all).not.toContain(secret.toLowerCase().replace(/^0x/, ''));
      expect(all).not.toMatch(/cookie|authorization|score/);
    }
  });
  it('asks MetaMask for nothing that could reach a key', () => {
    const m = JSON.parse(readFileSync(`${__dirname}/../snap.manifest.json`, 'utf8'));
    expect(Object.keys(m.initialPermissions).sort()).toEqual(['endowment:network-access', 'endowment:page-home', 'endowment:transaction-insight', 'snap_manageState']);
  });
  it('nothing at all until a ledger is set', async () => {
    const r = await insight(null, { to: THIEF });
    expect(r.critical).toBe(false);
    expect(r.text).toMatch(/no ledger is set/i);
    expect(seen).toEqual([]);
  });
});

describe('a ledger that fails or lies', () => {
  const unchecked = async (a: Answer) => {
    answers[RECENT] = a;
    const r = await insight(fake, { to: THIEF });
    expect(r.critical).toBe(false);
    expect(r.text).toMatch(/could not check/i);
    expect(r.text).not.toMatch(/not proof/i);
    return r;
  };
  it('an error', () => unchecked({ status: 500 }));
  it('no advisor, so no list of holds', async () => expect((await unchecked({ status: 404 })).text).toMatch(/no advisor/i));
  it('not JSON', () => unchecked({ body: '<html>' }));
  it('JSON of the wrong shape', () => unchecked({ body: '{"holds":7}' }));
  it('an endless answer', () => unchecked({ body: JSON.stringify({ holds: [], pad: 'x'.repeat(3_000_000) }) }));
  it('a redirect, which could lead to another host or to plain http', () => unchecked({ status: 302, headers: { location: `${env('ZV_TEST_LEDGER')}${RECENT}` } }));
  it('no answer', () => unchecked({ hang: true }));
  it('one bad entry never hides a good one', async () => {
    answers[RECENT] = holds({ payeeAddress: 7 }, null as never, hold({ reasons: 'x' }));
    expect((await insight(fake, { to: THIEF })).critical).toBe(true);
  });
  it('its text is shown as plain text, cut short', async () => {
    answers[RECENT] = holds(hold({ reasons: [`[click](https://evil.example) **ok**\u202e\n${'z'.repeat(5000)}`, ...Array(50).fill('more')] }));
    const { text } = await insight(fake, { to: THIEF });
    expect(text).toContain("DON'T TRUST");
    expect(text).not.toMatch(/z{300}|\u202e/);
    expect(text.split('more').length).toBeLessThan(12);
  });
  it('when the account read fails, a hold still warns, and no hold is not called checked', async () => {
    answers[RECENT] = holds(hold());
    answers[`/v1/accounts/${accountId(OWNER)}`] = { status: 500 };
    expect((await insight(fake, { to: THIEF })).critical).toBe(true);
    const r = await insight(fake, { to: OTHER });
    expect(r.text).toMatch(/could not check your own account/i);
  });
});

describe('settings', () => {
  it.each(['http://ledger.example', 'http://localhost:8080', 'ftp://x', 'ledger.example', 'javascript:alert(1)', 'https://user:pw@ledger.example', '', 'https://'])('refuses %s', (u) => expect(() => ledgerUrl(u)).toThrow());
  it.each([['https://ledger.example/', 'https://ledger.example'], [' https://ledger.example:8443/zv/?a=1#b ', 'https://ledger.example:8443/zv']])('%s', (a, b) => expect(ledgerUrl(a)).toBe(b));

  it('saves a ledger from the home page, and uses it', async () => {
    answers[RECENT] = holds(hold());
    const { onHomePage, onTransaction } = await installSnap();
    let home = await onHomePage();
    let screen = home.getInterface();
    await screen.typeInField('ledger', 'http://ledger.example');
    await screen.clickElement('save');
    screen = home.getInterface();
    expect(words(screen.content)).toMatch(/https/);
    expect(words(screen.content)).toMatch(/not saved/i);
    await screen.typeInField('ledger', fake);
    await screen.clickElement('save');
    expect(words(home.getInterface().content)).toMatch(/saved/i);
    const r = await onTransaction({ from: OWNER, to: THIEF } as never);
    expect((r.response as { result: { severity: string } }).result.severity).toBe('critical');
    home = await onHomePage();
    expect(words(home.getInterface().content)).toContain(new URL(fake).host);
  });
  it('refuses an account id that is not a number', async () => {
    const { onHomePage } = await installSnap();
    const home = await onHomePage();
    const screen = home.getInterface();
    await screen.typeInField('ledger', fake);
    await screen.typeInField('account', '../admin');
    await screen.clickElement('save');
    expect(words(home.getInterface().content)).toMatch(/not saved/i);
  });
  it('a stored setting that is not https is not used', async () => {
    const r = await insight('http://localhost:1', { to: THIEF });
    expect(r.text).toMatch(/no ledger is set/i);
  });
});
