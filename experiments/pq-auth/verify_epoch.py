"""Independent v2 object-level receipt and stable-principal replay verifier. Test only."""
import base64, copy, hashlib, json, math
from pathlib import Path
from cryptography.hazmat.primitives.serialization import load_der_public_key, Encoding, PublicFormat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

DOMAIN="zeptoverse.authorization.test.v2"
FIELDS=("domain","deployment","audience","principal","keyID","keyEpoch","policyHash","actionHash","nonce","issuedAt","expiresAt")
DIGESTS=("deployment","audience","principal","keyID","policyHash","actionHash","nonce")
MAX=2**53-1
def uint(n):
    # Node canonicalizes safe integral Number values; normalize equivalent JSON
    # numbers (including integral floats), while rejecting booleans and fractions.
    if type(n) not in (int,float) or (type(n) is float and (not math.isfinite(n) or not n.is_integer())) or not 0<=n<=MAX:
        raise ValueError("invalid safe integer")
    return int(n)
def hex_digest(s):
    return type(s) is str and len(s)==64 and all(c in "0123456789abcdef" for c in s)
def strict_json(path):
    def pairs(items):
        result={}
        for k,v in items:
            if k in result:raise ValueError("duplicate field")
            result[k]=v
        return result
    def constant(_):raise ValueError("non-JSON number")
    return json.loads(path.read_text(),object_pairs_hook=pairs,parse_constant=constant)
def b64(s,n=None):
    if type(s) is not str or (n is not None and len(s)!=((n+2)//3)*4):raise ValueError("invalid b64 length")
    raw=base64.b64decode(s,validate=True)
    if base64.b64encode(raw).decode()!=s or (n is not None and len(raw)!=n):raise ValueError("noncanonical b64")
    return raw
def key(der):
    k=load_der_public_key(der)
    if k.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)!=der:raise ValueError("noncanonical DER")
    return k
def canon(x):
    if type(x) is not dict or set(x)!=set(FIELDS) or x["domain"]!=DOMAIN:raise ValueError("intent")
    if not all(hex_digest(x[k]) for k in DIGESTS):raise ValueError("digest")
    epoch,issued,expires=map(uint,(x["keyEpoch"],x["issuedAt"],x["expiresAt"]))
    if not issued<expires or expires-issued>300000:raise ValueError("expiry")
    normalized={**x,"keyEpoch":epoch,"issuedAt":issued,"expiresAt":expires}
    return json.dumps([normalized[k] for k in FIELDS],ensure_ascii=False,separators=(",",":")).encode("utf-8")
def verify_epoch(receipt,current,expected,now):
    try:
        if type(receipt) is not dict or set(receipt)!={"intent","ed25519","mlDsa65"}:return False
        if type(current) is not dict or set(current)!={"principal","keyEpoch","ed","pq"}:return False
        now=uint(now)
        i=receipt["intent"];payload=canon(i)
        if payload!=canon(expected):return False
        if not hex_digest(current["principal"]) or i["principal"]!=current["principal"] or uint(i["keyEpoch"])!=uint(current["keyEpoch"]):return False
        if not uint(i["issuedAt"])<=now<uint(i["expiresAt"]):return False
        ed_der,pq_der=current["ed"],current["pq"];ed,pq=key(ed_der),key(pq_der)
        if not isinstance(ed,Ed25519PublicKey) or not isinstance(pq,MLDSA65PublicKey):return False
        identifier=hashlib.sha256(b"zeptoverse.hybrid-key.test.v1\0"+hashlib.sha256(ed_der).digest()+hashlib.sha256(pq_der).digest()).hexdigest()
        if i["keyID"]!=identifier:return False
        ed.verify(b64(receipt["ed25519"],64),payload);pq.verify(b64(receipt["mlDsa65"],3309),payload)
        return True
    except (ValueError,TypeError,KeyError,InvalidSignature,UnsupportedAlgorithm,OverflowError):return False
MAX_EPOCH_WIRE_BYTES=8192
def encode_epoch_wire(receipt):
    if type(receipt) is not dict or set(receipt)!={"intent","ed25519","mlDsa65"}:raise ValueError("receipt")
    i=receipt["intent"]
    canon(i)
    b64(receipt["ed25519"],64);b64(receipt["mlDsa65"],3309)
    intent={k:uint(i[k]) if k in ("keyEpoch","issuedAt","expiresAt") else i[k] for k in FIELDS}
    raw=json.dumps({"intent":intent,"ed25519":receipt["ed25519"],"mlDsa65":receipt["mlDsa65"]},ensure_ascii=False,separators=(",",":")).encode("utf-8")
    if len(raw)>MAX_EPOCH_WIRE_BYTES:raise ValueError("wire cap")
    return raw
def verify_epoch_wire(raw,current,expected,now):
    try:
        if type(raw) is not bytes or not 0<len(raw)<=MAX_EPOCH_WIRE_BYTES:return False
        def pairs(items):
            result={}
            for k,v in items:
                if k in result:raise ValueError("duplicate member")
                result[k]=v
            return result
        def non_integer(_):raise ValueError("non-integer lexical form")
        receipt=json.loads(raw.decode("utf-8","strict"),object_pairs_hook=pairs,parse_float=non_integer,parse_constant=non_integer)
        return raw==encode_epoch_wire(receipt) and verify_epoch(receipt,current,expected,now)
    except (ValueError,TypeError,KeyError,UnicodeError,RecursionError,OverflowError):return False

def materialize(f,c):
    r=copy.deepcopy(f["receipts"][c.get("receipt","old")])
    expected={**f["expected"][c.get("expected","old")],**c.get("expectedPatch",{})}
    r["intent"].update(c.get("intentPatch",{}));r.update(c.get("receiptPatch",{}))
    if "deleteSignature" in c:r.pop(c["deleteSignature"],None)
    if "flipSignature" in c:
        name=c["flipSignature"];raw=bytearray(b64(r[name]));raw[0]^=1;r[name]=base64.b64encode(raw).decode()
    if "suffixSignature" in c:r[c["suffixSignature"]]+="\n"
    registry={**f["registries"][c.get("registry","old")],**c.get("registryPatch",{})}
    current={**registry,"ed":b64(f["publicKeys"][registry["ed"]]),"pq":b64(f["publicKeys"][registry["pq"]])}
    return r,current,expected,c.get("now",f["now"])
def run():
    path=Path(__file__).with_name("epoch-vectors.json")
    assert hashlib.sha256(path.read_bytes()).hexdigest()=="3ac1eb5f9b608a5e1d42783cc552ba6ab38511c6511e5f27bb26c605a200a13e"
    f=strict_json(path)
    for c in f["cases"]:
        assert verify_epoch(*materialize(f,c))==c["pass"],c["name"]
    # Additional number representation parity with Node Number.
    r,current,expected,now=materialize(f,{"receipt":"rotated","expected":"rotated","registry":"rotated"})
    r["intent"]["keyEpoch"]=1.0;current["keyEpoch"]=1.0;expected["keyEpoch"]=1.0
    r["intent"]=dict(reversed(list(r["intent"].items())))
    assert verify_epoch(r,current,expected,float(now))
    seen=set()
    for c in f["replay"]:
        r,current,expected,now=materialize(f,c)
        k=tuple(r["intent"][x] for x in ("deployment","principal","audience","nonce"))
        passed=verify_epoch(r,current,expected,now) and k not in seen and len(seen)<4096
        if passed:seen.add(k)
        assert passed==c["pass"],c["receipt"]
    path2=Path(__file__).with_name("epoch-python-vector.json")
    assert hashlib.sha256(path2.read_bytes()).hexdigest()=="ce779a73fb186efdeef72b6ef43b2b26febcbc6ca5e8e81ffb11ad49965b2b8e"
    back=strict_json(path2);ctx={**back["registry"],"ed":b64(back["publicKeys"]["ed"]),"pq":b64(back["publicKeys"]["pq"])}
    assert verify_epoch(back["receipt"],ctx,back["expected"],back["now"])
    print(f"Python v2: {len(f['cases'])}/{len(f['cases'])} decisions; {len(f['replay'])}/{len(f['replay'])} replay decisions; integral number parity checked")
if __name__=="__main__":run()
