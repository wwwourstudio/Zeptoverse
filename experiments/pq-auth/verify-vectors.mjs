import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { verifyReceipt,createReplayGate } from './receipt.mjs';
const f=JSON.parse(readFileSync(new URL('./vectors.json',import.meta.url),'utf8'));
const key=s=>createPublicKey({key:Buffer.from(s,'base64'),type:'spki',format:'der'});
const ed=key(f.publicKeys.ed),pq=key(f.publicKeys.pq),wrong=key(f.publicKeys.wrongPq);
for(const c of f.cases){
 const r=structuredClone(f.receipt);Object.assign(r.intent,c.intentPatch??{});
 if(c.deleteSignature)delete r[c.deleteSignature];
 if(c.flipSignature){let b=Buffer.from(r[c.flipSignature],'base64');b[0]^=1;r[c.flipSignature]=b.toString('base64')}
 const context={ed,pq:c.wrongKey?wrong:pq,expected:{...f.expected,...c.expectedPatch},now:c.now??f.now};
 assert.equal(verifyReceipt(r,context),c.pass,c.name);
}
const gate=createReplayGate(),ctx={ed,pq,expected:f.expected,now:f.now};
assert(gate(f.receipt,ctx));assert(!gate(f.receipt,ctx));
console.log('Node frozen vectors: '+f.cases.length+'/'+f.cases.length+'; valid then replay denied');
