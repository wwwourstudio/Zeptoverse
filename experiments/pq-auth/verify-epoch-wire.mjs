import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash,createPublicKey} from 'node:crypto';
import {encodeEpochWire,verifyEpochWire,verifyEpoch,MAX_EPOCH_WIRE_BYTES} from './epoch-receipt.mjs';
const read=(name,sha)=>{const raw=readFileSync(new URL(name,import.meta.url));assert.equal(createHash('sha256').update(raw).digest('hex'),sha);return JSON.parse(raw);};
const cases=read('./epoch-wire-cases.json','5011ad1bd014800fc2509112716e14991064d058eb9f5a50b09f2eedcf97444e');
const f=read('./epoch-vectors.json','3ac1eb5f9b608a5e1d42783cc552ba6ab38511c6511e5f27bb26c605a200a13e');
const b=read('./epoch-python-vector.json','ce779a73fb186efdeef72b6ef43b2b26febcbc6ca5e8e81ffb11ad49965b2b8e');
const key=s=>createPublicKey({key:Buffer.from(s,'base64'),format:'der',type:'spki'});
function source(c){
 if(c.source==='python')return {r:b.receipt,ctx:{current:{...b.registry,ed:key(b.publicKeys.ed),pq:key(b.publicKeys.pq)},expected:b.expected,now:b.now}};
 const name=c.source==='rotated'?'rotated':'old',reg=f.registries[name];
 return {r:f.receipts[name],ctx:{current:{...reg,ed:key(f.publicKeys[reg.ed]),pq:key(f.publicKeys[reg.pq])},expected:f.expected[name],now:f.now}};
}
const hash=createHash('sha256');
for(const c of cases.cases){
 const {r,ctx}=source(c);
 let raw=encodeEpochWire(r);
 if(c.replace){const text=raw.toString('utf8');assert(text.includes(c.replace[0]),c.name);raw=Buffer.from(text.replace(...c.replace));}
 if(c.reorderOuter)raw=Buffer.from(JSON.stringify({mlDsa65:r.mlDsa65,ed25519:r.ed25519,intent:r.intent}));
 if(c.prependHex)raw=Buffer.concat([Buffer.from(c.prependHex,'hex'),raw]);
 if(c.appendHex)raw=Buffer.concat([raw,Buffer.from(c.appendHex,'hex')]);
 if(c.padTo)raw=Buffer.concat([raw,Buffer.alloc(c.padTo-raw.length,32)]);
 if(c.empty)raw=Buffer.alloc(0);
 if(c.repeat)raw=Buffer.from('['.repeat(c.repeat)+'0'+']'.repeat(c.repeat));
 if(c.context==='expired')ctx.now=r.intent.expiresAt;
 if(c.context==='retired')ctx.current.keyEpoch++;
 const result=verifyEpochWire(raw,ctx);assert.equal(result,c.pass,c.name);
 hash.update(c.name+'\0').update(raw).update(Buffer.from([Number(result)]));
}
const {r,ctx}=source({});
assert.equal(MAX_EPOCH_WIRE_BYTES,8192);
assert(verifyEpoch(r,ctx));
assert(verifyEpochWire(Uint8Array.from(encodeEpochWire(r)),ctx));
assert(!verifyEpochWire(encodeEpochWire(r).toString(),ctx));
assert(!verifyEpochWire(encodeEpochWire(r).buffer,ctx));
assert(!verifyEpochWire(encodeEpochWire(r),undefined));
const bad={...r,intent:{...r.intent,nonce:r.intent.nonce+'\n'}};
assert.throws(()=>encodeEpochWire(bad));
assert(!verifyEpoch(bad,{...ctx,expected:bad.intent}));
const reordered={mlDsa65:r.mlDsa65,ed25519:r.ed25519,intent:Object.fromEntries(Object.entries(r.intent).reverse())};
assert(encodeEpochWire(reordered).equals(encodeEpochWire(r)));
console.log('Node strict wire: '+cases.cases.length+'/'+cases.cases.length+' decisions; case digest '+hash.digest('hex'));
