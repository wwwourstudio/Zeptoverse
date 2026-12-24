import { generateKeyPairSync,createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import {DOMAIN,issuerID,issue,verifyReceipt,createReplayGate} from './receipt.mjs';
const e=generateKeyPairSync('ed25519'),m=generateKeyPairSync('ml-dsa-65'),other=generateKeyPairSync('ml-dsa-65');
const enc=k=>k.export({type:'spki',format:'der'}).toString('base64');
const h=x=>createHash('sha256').update(x).digest('hex');
const intent={domain:DOMAIN,deployment:h('test deployment'),audience:h('test audience'),issuer:issuerID(e.publicKey,m.publicKey),policyHash:h('test policy'),actionHash:h('test action'),nonce:h('nonce'),issuedAt:1000,expiresAt:61000};
const receipt=issue(intent,e.privateKey,m.privateKey);
const cases=[
 {name:'valid',pass:true},
 {name:'changed audience',intentPatch:{audience:h('different')},expectedPatch:{audience:h('different')},pass:false},
 {name:'changed action',intentPatch:{actionHash:h('different')},expectedPatch:{actionHash:h('different')},pass:false},
 {name:'wrong expected policy',expectedPatch:{policyHash:h('different')},pass:false},
 {name:'expired',now:61000,pass:false},
 {name:'not yet valid',now:999,pass:false},
 {name:'missing ML-DSA',deleteSignature:'mlDsa65',pass:false},
 {name:'bit flip Ed25519',flipSignature:'ed25519',pass:false},
 {name:'bit flip ML-DSA',flipSignature:'mlDsa65',pass:false},
 {name:'wrong ML-DSA key',wrongKey:true,pass:false},
 {name:'extra unsigned field',intentPatch:{extra:'x'},pass:false},
 {name:'unknown version',intentPatch:{domain:'zeptoverse.authorization.test.v2'},expectedPatch:{domain:'zeptoverse.authorization.test.v2'},pass:false},
];
const f={version:1,publicKeys:{ed:enc(e.publicKey),pq:enc(m.publicKey),wrongPq:enc(other.publicKey)},receipt,expected:intent,now:2000,cases};
for(const c of cases){
 const r=structuredClone(receipt);Object.assign(r.intent,c.intentPatch??{});
 if(c.deleteSignature)delete r[c.deleteSignature];
 if(c.flipSignature){let b=Buffer.from(r[c.flipSignature],'base64');b[0]^=1;r[c.flipSignature]=b.toString('base64')}
 const ctx={ed:e.publicKey,pq:c.wrongKey?other.publicKey:m.publicKey,expected:{...intent,...c.expectedPatch},now:c.now??f.now};
 if(verifyReceipt(r,ctx)!==c.pass)throw Error('node mismatch '+c.name)
}
let gate=createReplayGate();let ctx={ed:e.publicKey,pq:m.publicKey,expected:intent,now:2000};
if(!gate(receipt,ctx)||gate(receipt,ctx))throw Error('replay mismatch');
writeFileSync('vectors.json',JSON.stringify(f,null,2)+'\n');
console.log('Node: 12/12 decisions; replay accepted then denied');
