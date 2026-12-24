"""Generate one Python-signed v2 public fixture; private test keys are not saved."""
import base64,hashlib,json,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from verify_epoch import DOMAIN,canon,verify_epoch
def h(s):return hashlib.sha256(s.encode()).hexdigest()
def enc(b):return base64.b64encode(b).decode()
ed=Ed25519PrivateKey.generate();pq=MLDSA65PrivateKey.generate()
ed_pub=ed.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
pq_pub=pq.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
keyid=hashlib.sha256(b"zeptoverse.hybrid-key.test.v1\0"+hashlib.sha256(ed_pub).digest()+hashlib.sha256(pq_pub).digest()).hexdigest()
i={"domain":DOMAIN,"deployment":h("python fixture deployment"),"audience":h("python fixture audience"),"principal":h("python fixture principal"),"keyID":keyid,"keyEpoch":7,"policyHash":h("python policy"),"actionHash":h("inert python action"),"nonce":h("python fixture nonce"),"issuedAt":5000,"expiresAt":65000}
payload=canon(i)
r={"intent":i.copy(),"ed25519":enc(ed.sign(payload)),"mlDsa65":enc(pq.sign(payload))}
current={"principal":i["principal"],"keyEpoch":i["keyEpoch"],"ed":ed_pub,"pq":pq_pub}
assert verify_epoch(r,current,i,6000)
f={"version":2,"receipt":r,"expected":i,"registry":{"principal":i["principal"],"keyEpoch":i["keyEpoch"]},"publicKeys":{"ed":enc(ed_pub),"pq":enc(pq_pub)},"now":6000}
with Path(sys.argv[1] if len(sys.argv)>1 else "epoch-python-vector.json").open("x") as out:out.write(json.dumps(f,indent=2)+"\n")
