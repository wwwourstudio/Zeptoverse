"""Train Zeptoverse's risk advisor: a tiny MLP that scores one queued transfer.

    python3 advisor/train.py            # writes advisor/model.json, service/src/risk_weights.rs,
                                        # service/tests/risk-vectors.json

The model only ADVISES. Zeptoverse lets it hold a queued transfer for at most `maxAdvice` ticks,
once (guarantees 11-14, proved in Zeptoverse.lean); it can never move, freeze or block money.

The training data is SYNTHETIC: transfer contexts drawn from a generator whose rates and shapes
are assumptions written below, not measurements of real fraud. Retrain on real labelled traffic
before trusting the recall numbers this prints.

The features here must match `service/src/risk.rs` exactly; `risk-vectors.json` checks that.
"""
import json, math, os, sys
import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NF = 10
FEATURES = ["unfamiliar_payee", "lookalike", "amount_vs_usual", "drain", "burst", "dormant",
            "thin_history", "payee_unfunded", "fresh_outflow", "payee_jump"]
HIDDEN = [64, 32]
BURST_WINDOW = 20          # ticks
DORMANT_SCALE = 2000.0     # ticks
TRUST_PAYMENTS = 3         # a payee is familiar after this many payments…
TRUST_AGE = 500.0          # …the first at least this many ticks ago (one warm-up payment earns little)
FLOW_WINDOW = 500          # ticks looked back for money leaving to unfamiliar payees
HEX = "0123456789abcdef"


# ---------- features (mirror of risk.rs) ----------

def norm_addr(a):
    a = a.strip().lower()
    return a[2:] if a.startswith("0x") else a

def affix(a, b):
    """Characters shared at the start (≤ 8) plus at the end (≤ 8), out of 16."""
    p = 0
    while p < 8 and p < len(a) and p < len(b) and a[p] == b[p]:
        p += 1
    s = 0
    while s < 8 and s < len(a) and s < len(b) and a[-1 - s] == b[-1 - s]:
        s += 1
    return (p + s) / 16.0

def features(ctx):
    """ctx: history [[payee_addr, amount, t], ...] (payer's settled outgoing, newest first),
    now, balance, amount, payee, recent (payer transfers in the burst window, this one excluded),
    payee_balance."""
    hist = ctx["history"]
    now = float(ctx["now"])
    payee = norm_addr(ctx["payee"])
    seen = {}                                            # address -> (payments, first paid at)
    most = {}                                            # address -> largest amount paid
    for h in hist:
        a = norm_addr(h[0]); n, first = seen.get(a, (0, float(h[2])))
        seen[a] = (n + 1, min(first, float(h[2])))
        most[a] = max(most.get(a, 0.0), float(h[1]))
    def familiar(a):
        n, first = seen.get(a, (0, now))
        return min(1.0, n / TRUST_PAYMENTS) * min(1.0, max(0.0, now - first) / TRUST_AGE)
    fam = familiar(payee)
    look = max((affix(payee, k) for k in seen if k != payee), default=0.0) if fam < 0.5 else 0.0
    amt = float(ctx["amount"])
    out_all = sum(float(h[1]) for h in hist if float(h[2]) > now - FLOW_WINDOW)
    out_new = sum(float(h[1]) for h in hist if float(h[2]) > now - FLOW_WINDOW and familiar(norm_addr(h[0])) < 0.5)
    if fam < 0.5:
        out_new += amt
    fresh = min(1.0, out_new / max(1.0, float(ctx["balance"]) + out_all))
    if hist:
        med = float(np.median([float(h[1]) for h in hist]))
        ratio = max(-3.0, min(3.0, math.log10((amt + 1.0) / (med + 1.0)))) / 3.0
        gap = max(0.0, float(ctx["now"]) - max(float(h[2]) for h in hist))
        dormant = min(1.0, math.log1p(gap) / math.log1p(DORMANT_SCALE))
    else:
        ratio, dormant = 0.0, 0.0
    drain = min(1.0, amt / max(1.0, float(ctx["balance"])))
    burst = min(1.0, float(ctx["recent"]) / 5.0)
    thin = 1.0 / (1.0 + len(hist))
    unfunded = 1.0 if int(ctx["payee_balance"]) == 0 else 0.0
    # How far past the most this payer ever sent this payee (0 for a payee never paid: the first
    # feature covers that). A patient thief warms an address up with small payments, then drains.
    jump = 0.0
    if payee in most:
        jump = max(0.0, min(3.0, math.log10((amt + 1.0) / (most[payee] + 1.0)))) / 3.0
    return [1.0 - fam, look, ratio, drain, burst, dormant, thin, unfunded, fresh, jump]


# ---------- synthetic contexts (ASSUMPTIONS) ----------

def rand_addr(rng):
    return "".join(rng.choice(list(HEX), 40))

def lookalike_of(rng, a):
    k1, k2 = rng.integers(3, 7), rng.integers(3, 7)
    mid = "".join(rng.choice(list(HEX), 40 - k1 - k2))
    return a[:k1] + mid + a[40 - k2:]

def base_user(rng):
    contacts = [rand_addr(rng) for _ in range(rng.integers(1, 11))]
    n = int(min(250, rng.geometric(1 / 40))) - 1       # many users have short histories; some have none
    median = float(10 ** rng.uniform(2, 7))             # typical payment size, in base units
    now = int(rng.integers(3000, 50000))
    t = now - int(rng.exponential(100))
    hist = []
    for _ in range(n):
        hist.append([rng.choice(contacts), int(median * rng.lognormal(0, 0.8)) + 1, max(0, t)])
        t -= int(rng.exponential(60)) + 1
    balance = int(median * rng.uniform(5, 200))
    return contacts, hist, median, now, balance

def benign(rng):
    contacts, hist, median, now, balance = base_user(rng)
    if rng.random() < 0.05:                              # a brand-new user's first, ordinary payment
        hist = []
    if rng.random() < 0.03 and hist:                    # a user coming back after a long break
        shift = int(rng.uniform(2000, 20000))
        hist = [[a, m, max(0, t - shift)] for a, m, t in hist]
    if rng.random() < 0.85 or not contacts:
        payee, unfunded = rng.choice(contacts), rng.random() < 0.05
    else:
        payee, unfunded = rand_addr(rng), rng.random() < 0.5
    amount = int(median * rng.lognormal(0, 0.8)) + 1
    if rng.random() < 0.05:
        amount = int(amount * rng.uniform(5, 30))        # an occasional big purchase
    if rng.random() < 0.02 and hist:                     # moving savings to a long-time contact
        payee, unfunded = hist[-1][0], False
        hist = hist + [[payee, int(median), max(0, hist[-1][2] - 600)]]
        amount = int(balance * rng.uniform(0.5, 1.0))
    amount = min(amount, balance)
    return dict(history=hist, now=now, balance=balance, amount=amount, payee=payee,
                recent=int(rng.poisson(0.3)), payee_balance=0 if unfunded else 1)

def attack(rng, kind):
    contacts, hist, median, now, balance = base_user(rng)
    payee, unfunded = rand_addr(rng), rng.random() < 0.7
    amount = int(median * rng.lognormal(0, 0.8)) + 1
    recent = int(rng.poisson(0.3))
    if kind == "poisoning":                             # look-alike of a real contact
        payee = lookalike_of(rng, rng.choice(contacts))
    elif kind == "drain":                               # empty the account to a new address
        amount = int(balance * rng.uniform(0.8, 1.0))
        unfunded = rng.random() < 0.8
    elif kind == "burst":                               # decoys and splits
        recent = int(rng.integers(2, 7))
        amount = int(median * rng.uniform(0.05, 1.0)) + 1
    elif kind == "dormant":                             # a stolen backup used much later
        shift = int(rng.uniform(1000, 20000))
        hist = [[a, m, max(0, t - shift)] for a, m, t in hist]
        amount = int(balance * rng.uniform(0.3, 1.0))
    elif kind == "warmup":                              # small payments first, so the address looks known
        for i in range(int(rng.integers(1, 4))):
            hist = [[payee, max(1, int(median * rng.uniform(0.02, 1.0))), max(0, now - int(rng.integers(21, 400)))]] + hist
        amount = int(balance * rng.uniform(0.3, 1.0))
        unfunded = False
    elif kind == "patient":                             # warms an address up past the trust period, then drains
        for i in range(int(rng.integers(3, 6))):
            hist = [[payee, max(1, int(median * rng.uniform(0.02, 0.5))), max(0, now - 100 - int(rng.integers(150, 300)) * i)]] + hist
        amount = int(balance * rng.uniform(0.3, 1.0))
        unfunded = False
    elif kind == "drip":                                # slices spaced out past the burst window
        for i in range(int(rng.integers(0, 4))):
            hist = [[payee, int(balance * 0.15), max(0, now - 25 * (i + 1))]] + hist
        amount = int(balance * rng.uniform(0.1, 0.25))
        unfunded = False
    elif kind == "evasive":                             # a careful thief: looks like a normal payment
        unfunded = rng.random() < 0.5
    return dict(history=hist, now=now, balance=balance, amount=max(1, min(amount, balance)),
                payee=payee, recent=recent, payee_balance=0 if unfunded else 1)

KINDS = ["poisoning", "drain", "burst", "dormant", "warmup", "drip", "patient", "evasive"]

def dataset(rng, n_benign, n_each):
    ctx, y, kind = [], [], []
    for _ in range(n_benign):
        ctx.append(benign(rng)); y.append(0); kind.append("benign")
    for k in KINDS:
        for _ in range(n_each):
            ctx.append(attack(rng, k)); y.append(1); kind.append(k)
    X = np.array([features(c) for c in ctx])
    return ctx, X, np.array(y, float), np.array(kind)


# ---------- the model ----------

def init(rng, sizes):
    return [(rng.normal(0, math.sqrt(2 / a), (a, b)), np.zeros(b)) for a, b in zip(sizes, sizes[1:])]

def forward(params, X):
    acts = [X]
    h = X
    for i, (W, b) in enumerate(params):
        z = h @ W + b
        h = np.maximum(z, 0) if i < len(params) - 1 else 1 / (1 + np.exp(-z))
        acts.append(h)
    return acts

def train(params, X, y, w, rng, steps=6000, lr=3e-3, batch=512, l2=1e-4):
    m = [(np.zeros_like(W), np.zeros_like(b)) for W, b in params]
    v = [(np.zeros_like(W), np.zeros_like(b)) for W, b in params]
    for t in range(1, steps + 1):
        idx = rng.integers(0, len(X), batch)
        acts = forward(params, X[idx])
        g = (acts[-1][:, 0] - y[idx]) * w[idx] / w[idx].sum()
        g = g[:, None]
        for i in range(len(params) - 1, -1, -1):
            W, b = params[i]
            gW, gb = acts[i].T @ g + l2 * W, g.sum(0)
            if i > 0:
                g = (g @ W.T) * (acts[i] > 0)
            mW, mb = m[i]; vW, vb = v[i]
            mW = 0.9 * mW + 0.1 * gW; mb = 0.9 * mb + 0.1 * gb
            vW = 0.999 * vW + 0.001 * gW ** 2; vb = 0.999 * vb + 0.001 * gb ** 2
            m[i], v[i] = (mW, mb), (vW, vb)
            c1, c2 = 1 - 0.9 ** t, 1 - 0.999 ** t
            params[i] = (W - lr * (mW / c1) / (np.sqrt(vW / c2) + 1e-8),
                         b - lr * (mb / c1) / (np.sqrt(vb / c2) + 1e-8))
    return params


def main(seed=20261208):
    rng = np.random.default_rng(seed)
    _, Xtr, ytr, _ = dataset(rng, 40000, 4000)
    ctx_te, Xte, yte, kte = dataset(rng, 20000, 2000)
    w = np.where(ytr == 1, (ytr == 0).sum() / (ytr == 1).sum(), 1.0)
    params = train(init(rng, [NF, *HIDDEN, 1]), Xtr, ytr, w, rng, steps=24000)
    p = forward(params, Xte)[-1][:, 0]

    # Threshold: advise on at most 1% of normal transfers (held-out).
    thr = float(np.quantile(p[kte == "benign"], 0.99))
    report = {"threshold": thr, "false_positive_rate": float((p[kte == "benign"] >= thr).mean()),
              "recall": {k: float((p[kte == k] >= thr).mean()) for k in KINDS}}
    print(json.dumps(report, indent=2))

    model = {"features": FEATURES, "layers": [[W.tolist(), b.tolist()] for W, b in params],
             "threshold": thr, "seed": seed, "data": "synthetic (see advisor/train.py)",
             "heldout": report}
    with open(os.path.join(ROOT, "advisor", "model.json"), "w") as f:
        json.dump(model, f, indent=1)

    def arr(xs):
        return "[" + ", ".join(repr(float(x)) for x in xs) + "]"
    lines = ["// @generated by advisor/train.py — do not edit. Trained on SYNTHETIC data.",
             f"// Held-out: {report['false_positive_rate']:.4f} false positives; recall "
             + ", ".join(f"{k} {v:.2f}" for k, v in report["recall"].items()) + ".",
             f"pub const THRESHOLD: f64 = {thr!r};"]
    for i, (W, b) in enumerate(params):
        a, c = W.shape
        lines.append(f"pub const W{i}: [[f64; {c}]; {a}] = [" + ", ".join(arr(r) for r in W) + "];")
        lines.append(f"pub const B{i}: [f64; {c}] = {arr(b)};")
    with open(os.path.join(ROOT, "service", "src", "risk_weights.rs"), "w") as f:
        f.write("\n".join(lines) + "\n")

    # Cross-language vectors: contexts → features → score, for risk.rs to reproduce.
    pick = list(range(0, 20000, 997)) + [20000 + 2000 * j + i for j in range(len(KINDS)) for i in range(4)]
    vec = [{"ctx": ctx_te[i], "kind": str(kte[i]), "features": Xte[i].tolist(), "score": float(p[i])} for i in pick]
    with open(os.path.join(ROOT, "service", "tests", "risk-vectors.json"), "w") as f:
        json.dump(vec, f, indent=1)
    return report


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 20261208)
