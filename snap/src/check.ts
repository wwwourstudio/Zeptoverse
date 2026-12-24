// Asks a Zeptoverse ledger whether it has held a transfer to the address being paid.
//
// Two plain GETs, over HTTPS only, and nothing about the payment in either:
//   /v1/alerts?recent=1   the newest hold for each payee; matched here, so the ledger never learns
//                         who is being paid
//   /v1/accounts/ID       the user's own account: is one of its queued transfers held, is it frozen
import { blake3 } from '@noble/hashes/blake3.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export type Settings = { ledger: string; account?: string | undefined };
export type Result = {
  /** Set when a transfer to one of these addresses is, or recently was, on hold. */
  hold?: { address: string; reasons: string[] };
  notes: string[];
};

const TIMEOUT_MS = 4000;
const MAX_BYTES = 2_000_000;

/** The ledger address to use: https only, no user name or password, no query. Throws otherwise. */
export function ledgerUrl(text: string): string {
  let u: URL;
  try { u = new URL(text.trim()); } catch { throw new Error('That is not a web address. It must start with https://'); }
  if (u.protocol !== 'https:') throw new Error('The address must start with https://');
  if (u.username || u.password) throw new Error('The address must not contain a user name or password.');
  return u.origin + u.pathname.replace(/\/+$/, '');
}

/** An account id as the ledger writes it, or undefined for an empty field. Throws otherwise. */
export function accountNumber(text: string): string | undefined {
  const t = text.trim();
  if (t && !/^[0-9]{1,39}$/.test(t)) throw new Error('An account id is a number.');
  return t || undefined;
}

/** The id of the account an Ethereum address opens (zeptoverse::crypto::account_id). */
export function accountId(address: string): string {
  const key = new Uint8Array([2, 20, ...hexToBytes(address.slice(2).toLowerCase())]);
  const h = blake3(key, { context: utf8ToBytes('zeptoverse account id v1'), dkLen: 16 });
  return (BigInt(`0x${bytesToHex(h)}`) | (1n << 127n)).toString();
}

const ADDRESS = /^0x[0-9a-f]{40}$/;
// Token calls that move money, or let someone move it, and which argument says to whom.
const TOKEN_CALLS: Record<string, number> = {
  '0xa9059cbb': 0, // transfer(to, amount)
  '0x23b872dd': 1, // transferFrom(from, to, amount)
  '0x095ea7b3': 0, // approve(spender, amount)
};

/** Everyone a transaction pays: its own `to`, and the recipient inside a token call. */
export function recipients(tx: { to?: string | undefined; data?: string | undefined }): string[] {
  const to = tx.to?.toLowerCase();
  if (!to || !ADDRESS.test(to)) return [];
  const data = tx.data?.toLowerCase() ?? '';
  const arg = TOKEN_CALLS[data.slice(0, 10)];
  if (arg === undefined) return [to];
  const word = data.slice(10 + 64 * arg, 10 + 64 * (arg + 1));
  return word.length === 64 && /^[0-9a-f]+$/.test(word) ? [to, `0x${word.slice(24)}`] : [to];
}

type Answer = { status: number; body?: unknown };
async function read(url: string): Promise<Answer> {
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), TIMEOUT_MS);
  try {
    // A redirect could lead to another host or to plain http, so it counts as a failure.
    const r = await fetch(url, { method: 'GET', redirect: 'error', credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store', signal: abort.signal });
    if (!r.ok) return { status: r.status };
    const text = await r.text();
    return text.length > MAX_BYTES ? { status: 0 } : { status: r.status, body: JSON.parse(text) };
  } catch {
    return { status: 0 };
  } finally {
    clearTimeout(timer);
  }
}

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null;

/** The ledger's words, made harmless: visible characters only, short. They're shown as plain text. */
function plain(x: unknown): string[] {
  if (!Array.isArray(x)) return [];
  return x.filter((r) => typeof r === 'string').slice(0, 5)
    .map((r) => r.slice(0, 200).replace(/[\p{C}\p{Zl}\p{Zp}]/gu, ' ').trim()).filter(Boolean);
}

export async function check(settings: Settings, tx: { from?: string | undefined; to?: string | undefined; data?: string | undefined }): Promise<Result> {
  const to = recipients(tx);
  const notes: string[] = [];
  if (!to.length) return { notes: ['This transaction does not pay an address, so there was nothing to check.'] };
  const from = tx.from?.toLowerCase() ?? '';
  const own = settings.account ?? (ADDRESS.test(from) ? accountId(from) : undefined);
  const [recent, account] = await Promise.all([
    read(`${settings.ledger}/v1/alerts?recent=1`),
    own ? read(`${settings.ledger}/v1/accounts/${own}`) : Promise.resolve<Answer>({ status: 404 }),
  ]);

  // Which ledger account belongs to each address: the id it would open, or the one the ledger names.
  const owner = new Map(to.map((a) => [accountId(a), a]));
  let hold: Result['hold'];
  const holds = isObject(recent.body) ? recent.body.holds : undefined;
  if (Array.isArray(holds)) {
    for (const h of holds) {
      if (!isObject(h) || typeof h.payeeAddress !== 'string') continue;
      const address = h.payeeAddress.toLowerCase();
      if (!to.includes(address)) continue;
      if (typeof h.payee === 'string') owner.set(h.payee, address);
      hold ??= { address, reasons: plain(h.reasons) };
    }
  } else {
    notes.push(recent.status === 404 ? 'Could not check: this ledger has no advisor, so it keeps no list of held transfers.'
      : 'Could not check: the ledger did not give a usable answer.');
  }

  if (isObject(account.body)) {
    const queue = Array.isArray(account.body.queue) ? account.body.queue : [];
    for (const e of queue) {
      const address = isObject(e) && e.held === true ? owner.get(String(e.payee)) : undefined;
      if (!address) continue;
      hold ??= { address, reasons: [] };
      hold.reasons.unshift(...plain([`Your own transfer ${String((e as Record<string, unknown>).id)} to this address is on hold right now.`]));
      break;
    }
    if (account.body.frozen === true) notes.push('Your ledger account is frozen.');
  } else if (account.status !== 404) {
    notes.push('Could not check your own account on the ledger.');
  }
  if (!hold && !notes.some((n) => n.startsWith('Could not'))) {
    notes.push('This ledger has not held a transfer to this address lately. That is not proof the address is safe.');
  }
  return hold ? { hold, notes } : { notes };
}
