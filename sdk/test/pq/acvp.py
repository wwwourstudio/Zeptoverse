"""Cuts NIST's published ML-DSA vectors down to what the service uses: ML-DSA-65, whole messages with
a context string ("external", "pure"). Long outputs we recompute are kept as SHA-256.
  python3 -I acvp.py DIR OUT     DIR holds the three internalProjection.json files, named as below
Source: github.com/usnistgov/ACVP-Server, gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer}-FIPS204"""
import hashlib, json, sys

src, out = sys.argv[1:]
sha = lambda h: hashlib.sha256(bytes.fromhex(h)).hexdigest()
res = {"source": "github.com/usnistgov/ACVP-Server gen-val/json-files", "sha256": {}}


def groups(name):
    raw = open(f"{src}/ML-DSA-{name}-FIPS204-internalProjection.json", "rb").read()
    res["sha256"][name] = hashlib.sha256(raw).hexdigest()
    for g in json.loads(raw)["testGroups"]:
        if g["parameterSet"] == "ML-DSA-65" and g.get("signatureInterface", "external") == "external" and g.get("preHash", "pure") == "pure":
            yield from ((g, t) for t in g["tests"])


res["keyGen"] = [{"tcId": t["tcId"], "seed": t["seed"], "pk": sha(t["pk"]), "sk": sha(t["sk"])} for _, t in groups("keyGen")]
res["sigGen"] = [{"tcId": t["tcId"], "sk": t["sk"], "message": t["message"], "context": t["context"],
                  "rnd": t.get("rnd", "00" * 32), "signature": sha(t["signature"])} for _, t in groups("sigGen")]
res["sigVer"] = [{"tcId": t["tcId"], "pk": t["pk"], "message": t["message"], "context": t["context"],
                  "signature": t["signature"], "testPassed": t["testPassed"], "reason": t["reason"]} for _, t in groups("sigVer")]
json.dump(res, open(out, "w"), indent=0)
print({k: len(res[k]) for k in ("keyGen", "sigGen", "sigVer")})
