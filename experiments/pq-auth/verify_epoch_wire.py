"""Strict raw v2 wire conformance against frozen shared mutations; test only."""
import hashlib,json
from pathlib import Path
from verify_epoch import (b64,encode_epoch_wire,verify_epoch_wire,verify_epoch,materialize,MAX_EPOCH_WIRE_BYTES)
BASE=Path(__file__).parent
def read(name,sha):
    raw=(BASE/name).read_bytes()
    assert hashlib.sha256(raw).hexdigest()==sha
    return json.loads(raw)
cases=read("epoch-wire-cases.json","5011ad1bd014800fc2509112716e14991064d058eb9f5a50b09f2eedcf97444e")
f=read("epoch-vectors.json","3ac1eb5f9b608a5e1d42783cc552ba6ab38511c6511e5f27bb26c605a200a13e")
b=read("epoch-python-vector.json","ce779a73fb186efdeef72b6ef43b2b26febcbc6ca5e8e81ffb11ad49965b2b8e")
def source(c):
    if c.get("source")=="python":
        return b["receipt"],{**b["registry"],"ed":b64(b["publicKeys"]["ed"]),"pq":b64(b["publicKeys"]["pq"])},b["expected"],b["now"]
    name="rotated" if c.get("source")=="rotated" else "old"
    return materialize(f,{"receipt":name,"registry":name,"expected":name})
h=hashlib.sha256()
for c in cases["cases"]:
    r,current,expected,now=source(c)
    raw=encode_epoch_wire(r)
    if "replace" in c:
        a,z=map(str.encode,c["replace"]);assert a in raw,c["name"];raw=raw.replace(a,z,1)
    if c.get("reorderOuter"):raw=json.dumps({"mlDsa65":r["mlDsa65"],"ed25519":r["ed25519"],"intent":r["intent"]},separators=(",",":")).encode()
    if "prependHex" in c:raw=bytes.fromhex(c["prependHex"])+raw
    if "appendHex" in c:raw+=bytes.fromhex(c["appendHex"])
    if "padTo" in c:raw+=b" "*(c["padTo"]-len(raw))
    if c.get("empty"):raw=b""
    if "repeat" in c:raw=b"["*c["repeat"]+b"0"+b"]"*c["repeat"]
    if c.get("context")=="expired":now=r["intent"]["expiresAt"]
    if c.get("context")=="retired":current["keyEpoch"]+=1
    result=verify_epoch_wire(raw,current,expected,now)
    assert result==c["pass"],c["name"]
    h.update(c["name"].encode()+b"\0"+raw+bytes([result]))
r,current,expected,now=source({})
assert MAX_EPOCH_WIRE_BYTES==8192
assert verify_epoch(r,current,expected,now)
assert not verify_epoch_wire(encode_epoch_wire(r).decode(),current,expected,now)
assert not verify_epoch_wire(bytearray(encode_epoch_wire(r)),current,expected,now)
assert encode_epoch_wire({"mlDsa65":r["mlDsa65"],"ed25519":r["ed25519"],"intent":dict(reversed(list(r["intent"].items())))})==encode_epoch_wire(r)
print(f"Python strict wire: {len(cases['cases'])}/{len(cases['cases'])} decisions; case digest {h.hexdigest()}")
