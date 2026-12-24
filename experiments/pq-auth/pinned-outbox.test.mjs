import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,copyFileSync,writeFileSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {Worker} from 'node:worker_threads';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,issueEpoch} from './epoch-receipt.mjs';
import {initializeEpochOutbox,openEpochOutbox} from './epoch-outbox.mjs';
import {epochOutboxCommitment} from './epoch-outbox-witness.mjs';
import {GENESIS,witnessChainIntent,initializeWitnessChain,openWitnessChain} from './witness-chain.mjs';
import {stagePinnedIntent,readPinnedPending} from './pinned-outbox.mjs';
const h=s=>createHash('sha256').update(s).digest('hex');
const kp=()=>({ed:generateKeyPairSync('ed25519'),pq:generateKeyPairSync('ml-dsa-65')});
const payer=kp(),witness=kp();
const scope={deployment:h('deployment'),audience:h('witness-audience'),policyHash:h('witness-policy'),current:{principal:h('witness'),keyEpoch:0,ed:witness.ed.publicKey,pq:witness.pq.publicKey}};
function authorization(nonce,now=2000){
 const i={domain:DOMAIN_V2,deployment:scope.deployment,audience:h('payer-audience'),principal:h('payer'),keyEpoch:0,keyID:issuerID(payer.ed.publicKey,payer.pq.publicKey),policyHash:h('payer-policy'),actionHash:h('inert-action:'+nonce),nonce:h(nonce),issuedAt:1000,expiresAt:5000};
 return {receipt:issueEpoch(i,payer.ed.privateKey,payer.pq.privateKey),context:{current:{principal:i.principal,keyEpoch:0,ed:payer.ed.publicKey,pq:payer.pq.publicKey},expected:i,now}};
}
function publish(wpath,proposal,now=2000){
 const s={...proposal,issuedAt:1000,expiresAt:5000};
 const w=openWitnessChain(wpath,scope);
 try{assert.ok(w.advance(s,issueEpoch(witnessChainIntent(scope,s),witness.ed.privateKey,witness.pq.privateKey),now));
  // Test fixture retains returned pin in separate process memory; production
  // requires a separately authenticated and durable pin authority.
  return w.latest(now);
 }finally{w.close();}
}
function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'zv-pinned-outbox-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const outboxPath=join(dir,'outbox.db'),witnessPath=join(dir,'witness.db');initializeEpochOutbox(outboxPath,8);initializeWitnessChain(witnessPath,scope);
 const pin=publish(witnessPath,{sequence:1,previous:GENESIS,snapshotDigest:epochOutboxCommitment(outboxPath).digest});
 return {outboxPath,witnessPath,witnessScope:scope,pin};
}
const read=(x,now=2000)=>readPinnedPending({...x,now});
const stage=(x,nonce)=>stagePinnedIntent({...x,...authorization(nonce)});
test('staging is not a released pending intent; witness plus independent pin required after restart',t=>{
 const f=fixture(t);assert.deepEqual(read(f),{status:'ready',pending:[]});
 const a=stage(f,'one');assert.equal(a.status,'staged');
 assert.deepEqual(read(f),{status:'blocked'});assert.deepEqual(stage(f,'two'),{status:'blocked'});
 // Reopen raw fixture DB: crash after staging did not discard the intent.
 const o=openEpochOutbox(f.outboxPath);try{assert.equal(o.pending().length,1);}finally{o.close();}
 const newPin=publish(f.witnessPath,a.proposal,2001);
 assert.deepEqual(read(f,2001),{status:'blocked'}); // old independent pin
 const ready=read({...f,pin:newPin},2001);assert.equal(ready.status,'ready');assert.equal(ready.pending.length,1);assert.equal(ready.pending[0].id,a.id);
 assert.equal(stagePinnedIntent({...f,pin:newPin,...authorization('one',2001)}).status,'rejected');
});
test('restored outbox AND witness cannot satisfy independently retained newer pin',t=>{
 const f=fixture(t);
 copyFileSync(f.outboxPath,f.outboxPath+'.old');copyFileSync(f.witnessPath,f.witnessPath+'.old');
 const a=stage(f,'one');assert.equal(a.status,'staged');const externalPin=publish(f.witnessPath,a.proposal,2001);
 copyFileSync(f.outboxPath+'.old',f.outboxPath);copyFileSync(f.witnessPath+'.old',f.witnessPath);
 // Prior local-only verifier would accept old snapshot, but independent newer pin blocks.
 const w=openWitnessChain(f.witnessPath,scope);try{assert.equal(w.matchesOutbox(f.outboxPath,2001),true);}finally{w.close();}
 assert.deepEqual(read({...f,pin:externalPin},2001),{status:'blocked'});
 assert.deepEqual(stagePinnedIntent({...f,pin:externalPin,...authorization('other',2001)}),{status:'blocked'});
});
test('malformed, wrong, missing, expired or attacker-selected snapshot pin denied',t=>{
 const f=fixture(t);
 for(const pin of [null,{}, {...f.pin,sequence:2},{...f.pin,actionHash:h('wrong')},{...f.pin,snapshotDigest:h('wrong')},{...f.pin,extra:1}]){
  assert.deepEqual(read({...f,pin}),{status:'blocked'});assert.deepEqual(stage({...f,pin},'one'),{status:'blocked'});
 }
 assert.deepEqual(read(f,5000),{status:'blocked'});
});
test('competing cooperating stagers can create at most one unanchored successor',async t=>{
 const f=fixture(t),module=new URL('./pinned-outbox.mjs',import.meta.url).href;
 const code=`const {parentPort,workerData}=require('node:worker_threads');(async()=>{const {stagePinnedIntent}=await import(workerData.module);parentPort.postMessage(stagePinnedIntent(workerData.args));})().catch(e=>{throw e;});`;
 const results=await Promise.all(['one','two'].map(n=>new Promise((resolve,reject)=>{
  const worker=new Worker(code,{eval:true,workerData:{module,args:{...f,...authorization(n)}}});
  worker.on('message',resolve);worker.on('error',reject);worker.on('exit',c=>{if(c!==0)reject(Error('worker exit '+c));});
 })));
 assert.equal(results.filter(r=>r.status==='staged').length,1);assert.equal(results.filter(r=>r.status==='blocked').length,1);
 assert.equal(epochOutboxCommitment(f.outboxPath).records,1);assert.deepEqual(read(f),{status:'blocked'});
});
test('leftover staging lock does not get removed or expose pending records',t=>{
 const f=fixture(t),lock=f.outboxPath+'.stage.lock';writeFileSync(lock,'fixture crash');
 assert.deepEqual(stage(f,'one'),{status:'blocked'});assert.deepEqual(read(f),{status:'blocked'});
 assert.equal(existsSync(lock),true);assert.equal(epochOutboxCommitment(f.outboxPath).records,0);
});
test('no local-only pin is automatically synthesized, and raw API mutations remain gated in the view',t=>{
 const f=fixture(t);assert.deepEqual(read({...f,pin:undefined}),{status:'blocked'});
 const a=authorization('raw'),o=openEpochOutbox(f.outboxPath);
 try{assert.ok(o.accept(a.receipt,a.context));}finally{o.close();}
 assert.deepEqual(read(f),{status:'blocked'});
});
