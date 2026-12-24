import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createPublicKey,createHash} from 'node:crypto';
import {verifyEpoch} from './epoch-receipt.mjs';
const raw=readFileSync(new URL('./epoch-vectors.json',import.meta.url));
assert.equal(createHash('sha256').update(raw).digest('hex'),'3ac1eb5f9b608a5e1d42783cc552ba6ab38511c6511e5f27bb26c605a200a13e');
const f=JSON.parse(raw.toString('utf8'));
const b64=s=>{const b=Buffer.from(s,'base64');if(b.toString('base64')!==s)throw Error('noncanonical key');return b;};
const key=n=>{const b=b64(f.publicKeys[n]),k=createPublicKey({key:b,type:'spki',format:'der'});if(!k.export({type:'spki',format:'der'}).equals(b))throw Error('noncanonical DER');return k;};
function context(c,expected){
 const raw={...f.registries[c.registry??'old'],...c.registryPatch};
 return {current:{...raw,ed:key(raw.ed),pq:key(raw.pq)},expected,now:c.now??f.now};
}
function materialize(c){
 const r=structuredClone(f.receipts[c.receipt??'old']),expected={...f.expected[c.expected??'old'],...c.expectedPatch};
 Object.assign(r.intent,c.intentPatch??{});Object.assign(r,c.receiptPatch??{});
 if(c.deleteSignature)delete r[c.deleteSignature];
 if(c.flipSignature){const b=Buffer.from(r[c.flipSignature],'base64');b[0]^=1;r[c.flipSignature]=b.toString('base64');}
 if(c.suffixSignature)r[c.suffixSignature]+='\n';
 return {r,ctx:context(c,expected)};
}
for(const c of f.cases){const {r,ctx}=materialize(c);assert.equal(verifyEpoch(r,ctx),c.pass,c.name);}
const reordered=materialize({receipt:'rotated',expected:'rotated',registry:'rotated'});
reordered.r.intent=Object.fromEntries(Object.entries(reordered.r.intent).reverse());
assert(verifyEpoch(reordered.r,reordered.ctx));
const seen=new Set();
for(const c of f.replay){
 const {r,ctx}=materialize(c),valid=verifyEpoch(r,ctx),i=r.intent;
 const k=JSON.stringify([i.deployment,i.principal,i.audience,i.nonce]);
 const pass=valid&&!seen.has(k)&&seen.size<4096;if(pass)seen.add(k);
 assert.equal(pass,c.pass,c.receipt+' stable-principal replay');
}
console.log('Node v2: '+f.cases.length+'/'+f.cases.length+' decisions; '+f.replay.length+'/'+f.replay.length+' replay decisions');

const reverseRaw=readFileSync(new URL('./epoch-python-vector.json',import.meta.url));
assert.equal(createHash('sha256').update(reverseRaw).digest('hex'),'ce779a73fb186efdeef72b6ef43b2b26febcbc6ca5e8e81ffb11ad49965b2b8e');
const back=JSON.parse(reverseRaw.toString('utf8'));
const backKey=s=>{const b=b64(s),k=createPublicKey({key:b,type:'spki',format:'der'});assert(k.export({type:'spki',format:'der'}).equals(b));return k;};
const backCtx={current:{...back.registry,ed:backKey(back.publicKeys.ed),pq:backKey(back.publicKeys.pq)},expected:back.expected,now:back.now};
assert(verifyEpoch(back.receipt,backCtx));
assert(!verifyEpoch(back.receipt,{...backCtx,now:back.expected.expiresAt}));
assert(!verifyEpoch(back.receipt,{...backCtx,current:{...backCtx.current,keyEpoch:backCtx.current.keyEpoch+1}}));
console.log('Node: independent Python-signed v2 receipt, expiry and retirement checks passed');
