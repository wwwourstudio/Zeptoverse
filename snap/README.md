# Zeptoverse Warnings: a MetaMask Snap

Before you confirm a transaction, MetaMask shows **DON'T TRUST this address**, with the reason, if
your Zeptoverse ledger has held a transfer to that address.

## What it does

1. You open the Snap in MetaMask and set your ledger's address (`https://` only).
2. For each transaction, it makes two plain reads:
   - `GET /v1/alerts?recent=1`: the newest held transfer for each payee, with the advisor's reasons;
   - `GET /v1/accounts/ID`: your own account, to see if one of your own queued transfers to that
     address is on hold, or your account is frozen. The id comes from your wallet address, or from
     the settings if your deployment picked it by hand.
3. It compares both with who the transaction pays: its `to`, and for ERC-20 `transfer`,
   `transferFrom` and `approve`, the recipient inside the call.

It warns; it can't block. MetaMask shows a critical warning, and you can still confirm.

## What it never does

- **Never sees keys.** It asks for four permissions: transaction insights, network access, a home
  page, and storage (for the ledger address and account id, nothing else).
- **Never tells the ledger who you pay, or how much.** The matching happens in your wallet. The
  ledger does see your own account id and your IP address.
- **Never sends a score,** and never gets one: the ledger's alerts don't carry any.
- **Never says an address is safe.** If the ledger doesn't answer, answers nonsense, redirects or
  takes over 4 seconds, it says it could not check.

## On the ledger

Run it with the advisor (without one, nothing is held for review) over HTTPS, and let the Snap in:

```bash
zeptoverse --advisor-key advisor.key --tls-cert tls.crt --tls-key tls.key --cors-origin null …
```

MetaMask runs a Snap without a web origin, so the browser sends `Origin: null`. Any sandboxed page
sends the same, so this lets every site read what the ledger already serves publicly. Admin and
replication calls stay out of reach (their token header is refused across origins).

## Limits

- **The list starts empty when the server starts**, and keeps the newest 1,000 payees. A standby has
  none until it's promoted. Your own queue is always current.
- **Anyone with money on the ledger can get an address held** by sending it a payment that looks
  like a theft, so a warning means "check who this is", not proof of fraud. A mere first payment
  to a new payee is a notice, not a hold, and isn't on the list.
- **It sees `to` and the three token calls above.** A recipient inside a swap, a batch, a permit
  signature or a smart account's call isn't checked.
- **It matches Ethereum addresses only**, on any chain, since an address is the same key on each.
- **Tested in MetaMask's simulator** (`@metamask/snaps-jest`) against a real ledger over TLS, not in
  the MetaMask extension itself. It isn't published or audited: MetaMask lets only allowlisted
  Snaps into its normal version, so until then it needs MetaMask Flask, the developer version.

## Build and test

```bash
(cd ../service && cargo build --release)   # the tests run a real ledger
npm ci && ./test/run.sh                    # 38 tests
```

`snap.manifest.json` holds the built bundle's hash; CI rebuilds and compares it.
