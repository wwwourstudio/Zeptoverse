# Zeptoverse hybrid authorization v2 — test interoperability contract

Author: Uncle Ted. **Experimental object and strict raw-byte profiles; not a payment rail or production network protocol.**

## Signed intent

An intent contains exactly the following fields. Order in the input object is immaterial. The signed message is the UTF-8 encoding of a compact JSON array in this fixed order, with no whitespace:

```text
[domain,deployment,audience,principal,keyID,keyEpoch,policyHash,actionHash,nonce,issuedAt,expiresAt]
```

- `domain` is exactly `zeptoverse.authorization.test.v2`.
- `deployment`, `audience`, `principal`, `keyID`, `policyHash`, `actionHash`, `nonce` are lowercase 64-character ASCII hex strings. The application must authenticate the external facts referenced by these digests; hashing a claim does not establish truth.
- `keyEpoch`, `issuedAt`, `expiresAt` are nonnegative safe integer JSON values (0 through 2^53−1), canonicalized to decimal integers. Booleans, fractional or unsafe values are rejected. Time convention is milliseconds with a separately trusted clock for production; fixtures use fixed illustrative clock values. Require issuedAt < expiresAt, lifetime ≤300000, and issuedAt ≤ verifierNow < expiresAt.
- `principal` is stable across key epochs; it is not itself proof of an identity or account.

The key identifier is lowercase hex SHA-256 of the concatenation of ASCII `zeptoverse.hybrid-key.test.v1`, a zero byte, the SHA-256 digest of canonical Ed25519 public SPKI DER, and the SHA-256 digest of canonical ML-DSA-65 public SPKI DER. The existing v1 fingerprint namespace is intentionally retained. v2 receipt context and version are independently bound by the signed domain and epoch.

## Receipt object and verification

Exactly three members: `intent`, `ed25519`, `mlDsa65`. Both signatures are required over the identical canonical bytes, via standard Ed25519 and pure ML-DSA-65 (empty ML-DSA context; no application prehash). Signature encodings are canonical padded RFC 4648 base64, decoded lengths exactly 64 and 3309 bytes. Missing, added or malformed fields, wrong signatures/algorithms or unknown version fail closed.

Verifier receives **independently pinned** `expected` intent and current `{principal,keyEpoch,ed,pq}` public-key registry state plus `now`. It compares canonical bytes to expected, requires exact current principal/epoch and computed paired fingerprint, verifies both signatures and valid time. Never derive expected or registry keys/epoch from the untrusted receipt. An old, unexpired receipt fails if the independently trusted current registry has rotated. Verification of historic provenance is distinct and requires historical authority evidence; do not revive old keys for authorization. No silent downgrade to v1.

Pure verification is stateless. For authorization consumption the stable nonce key is `[deployment,principal,audience,nonce]`; a valid freshly signed rotated-epoch receipt cannot consume this key twice. Persistent atomic consumption and externally independent rollback prevention are distinct implementation requirements, not guaranteed by this schema. Existing outbox/witness examples are test-only.

## Frozen interoperability fixtures

- `epoch-vectors.json` SHA-256 `3ac1eb5f9b608a5e1d42783cc552ba6ab38511c6511e5f27bb26c605a200a13e`: Node-generated signatures, public keys and independently supplied expected values; 32 object decisions and 5 bounded stable-principal replay decisions. Includes epoch rotation, context changes, missing/tampered signatures, noncanonical base64, wrong key algorithm, v1 downgrade, safe-integer limits, expiry boundaries, and unsigned fields.
- `epoch-python-vector.json` SHA-256 `ce779a73fb186efdeef72b6ef43b2b26febcbc6ca5e8e81ffb11ad49965b2b8e`: independently Python-generated signed bytes and public keys, verified by Node, including expiry and epoch retirement negative checks.
- The fixture generation scripts use ephemeral test keys and refuse overwrite. Never regenerate vectors merely to get tests passing. Explicit versioned review/canonical hash updates required.
- Run `node experiments/pq-auth/verify-epoch-vectors.mjs` and `python experiments/pq-auth/verify_epoch.py` (Python cryptography 50.0.0, Node 24 with ML-DSA). Different language encoders and OpenSSL runtimes, not independently developed cryptographic primitives or official known-answer vectors. Both also check input object field reorder; Python normalizes equivalent integral numeric representations.

## Strict raw-byte receipt profile (test only)

A complete transport message must be one UTF-8 JSON object, 1–8192 bytes inclusive; maximum applies before decoding, parsing or crypto. No byte order mark, whitespace, trailing bytes or invalid UTF-8. This intentionally stricter profile is separate from the permissive object API. The receipt object members are exactly `intent`, `ed25519`, `mlDsa65` **in that order**; intent members appear in the signed-intent list order above. Encode as compact JSON with literal ASCII field names and values. Only canonical decimal integer lexical forms (0 or nonzero digit followed by digits) are allowed, no exponent, fractional notation, -0, leading zero, alternate escape or quoted number. All digests are exactly 64 ASCII hex bytes; both canonical base64 signatures are mandatory.

Node receives a byte array and reconstructs the exact canonical encoding of the parsed structurally validated object, then requires **byte-for-byte equality before verifying or using it**. This rejects duplicates even when JSON.parse discards them, including same-valued or escaped members; it is not a claim that JavaScript JSON.parse preserves duplicate provenance. Independent Python additionally rejects duplicate members during parsing, rejects float lexical forms and verifies the same canonical bytes. Both then call their existing cryptographic object verifier with independently supplied expected context, keys, epoch and time. Encoders only serialize structurally valid receipts; encoding is not verification. A transport must enforce this bound as bytes arrive, before buffering an entire untrusted network request; this module checks one supplied message and does not implement streaming/network admission.

Frozen mutation manifest `epoch-wire-cases.json` SHA-256 `5011ad1bd014800fc2509112716e14991064d058eb9f5a50b09f2eedcf97444e` references the pinned bidirectional receipts above, not newly generated keys. Both implementations make 33/33 decisions (three canonical positives and 30 negatives including duplicate fields, invalid UTF-8, BOM, escape aliases, noncanonical integers, extra fields, signature/action changes, caps, expiration and key retirement). Across the same case names, exact raw bytes and decisions the joint SHA-256 digest is `03bc86e2240b44994fde1b7e0b6a9c4726060e5b51052108c74cf9f47777cf80`. Reproduce `node experiments/pq-auth/verify-epoch-wire.mjs` and `python experiments/pq-auth/verify_epoch_wire.py`, plus both existing object-vector tests.

**Remaining boundaries:** no network framing/admission, independent registry freshness, persistent external anchor, authenticated transition/recovery, production settlement, FIPS-validated deployment or Bitcoin quantum-resistance claim. Independent qualified review and standardized known-answer fixtures remain required.
