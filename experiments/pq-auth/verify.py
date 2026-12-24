"""Independent protocol parser/verifier; test-only, no payment device or network."""
import base64, copy, hashlib, json, sys
from pathlib import Path
from cryptography.hazmat.primitives.serialization import load_der_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.exceptions import InvalidSignature

DOMAIN="zeptoverse.authorization.test.v1"
FIELDS=("domain","deployment","audience","issuer","policyHash","actionHash","nonce","issuedAt","expiresAt")
def strict_json(p):
    def pairs(items):
        out={}
        for k,v in items:
            if k in out:raise ValueError("duplicate field")
            out[k]=v
        return out
    return json.loads(p.read_text(),object_pairs_hook=pairs)
def b64(s,n=None):
    if type(s) is not str:raise ValueError("invalid base64")
    if n is not None and len(s)!=((n+2)//3)*4:raise ValueError("length")
    b=base64.b64decode(s,validate=True)
    if base64.b64encode(b).decode()!=s or (n is not None and len(b)!=n):raise ValueError("noncanonical")
    return b
def canon(x):
    if type(x) is not dict or set(x)!=set(FIELDS) or x["domain"]!=DOMAIN:raise ValueError("intent")
    for name in FIELDS[1:7]:
        s=x[name]
        if type(s) is not str or len(s)!=64 or any(c not in '0123456789abcdef' for c in s):raise ValueError("digest")
    a,b=x["issuedAt"],x["expiresAt"]
    if type(a) is not int or type(b) is not int or not (0<=a<b<=2**53-1) or b-a>300000:raise ValueError("expiry")
    return json.dumps([x[k] for k in FIELDS],ensure_ascii=False,separators=(',',':')).encode()
def verify_receipt(r,ed_der,pq_der,expected,now):
    try:
        if type(r) is not dict or set(r)!={"intent","ed25519","mlDsa65"} or type(now) is not int or abs(now)>2**53-1:return False
        i=r["intent"]; payload=canon(i)
        if payload!=canon(expected) or not i["issuedAt"]<=now<i["expiresAt"]:return False
        ed,pq=load_der_public_key(ed_der),load_der_public_key(pq_der)
        if not isinstance(ed,Ed25519PublicKey) or not isinstance(pq,MLDSA65PublicKey):return False
        issuer=hashlib.sha256(b'zeptoverse.hybrid-key.test.v1\0'+hashlib.sha256(ed_der).digest()+hashlib.sha256(pq_der).digest()).hexdigest()
        if i["issuer"]!=issuer:return False
        ed.verify(b64(r["ed25519"],64),payload)
        pq.verify(b64(r["mlDsa65"],3309),payload)
        return True
    except (ValueError,TypeError,KeyError,InvalidSignature,OverflowError):return False
def run():
    f=strict_json(Path(__file__).with_name("vectors.json"));keys=f["publicKeys"];passed=0
    for case in f["cases"]:
        r=copy.deepcopy(f["receipt"]);expected={**f["expected"],**case.get("expectedPatch",{})}
        r["intent"].update(case.get("intentPatch",{}))
        if "deleteSignature" in case:r.pop(case["deleteSignature"],None)
        if "flipSignature" in case:
            k=case["flipSignature"];s=bytearray(b64(r[k]));s[0]^=1;r[k]=base64.b64encode(s).decode()
        got=verify_receipt(r,b64(keys["ed"]),b64(keys["wrongPq" if case.get("wrongKey") else "pq"]),expected,case.get("now",f["now"]))
        assert got==case["pass"],case["name"];passed+=1
    print(f"Python: {passed}/{len(f['cases'])} decisions agree")
    # Replay is stateful policy, distinct from pure verification. Bounded local comparison.
    seen=set()
    def consume(r):
        if not verify_receipt(r,b64(keys["ed"]),b64(keys["pq"]),f["expected"],f["now"]):return False
        k=tuple(r["intent"][x] for x in ("deployment","issuer","audience","nonce"))
        if k in seen or len(seen)>=4096:return False
        seen.add(k);return True
    assert consume(f["receipt"]) and not consume(f["receipt"])
    print("Python: valid then replay denied")
if __name__=="__main__":run()
