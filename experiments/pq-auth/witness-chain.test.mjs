import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,copyFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {Worker} from 'node:worker_threads';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,issueEpoch} from './epoch-receipt.mjs';
import {initializeEpochOutbox,openEpochOutbox} from './epoch-outbox.mjs';
import {epochOutboxCommitment} from './epoch-outbox-witness.mjs';
import {GENESIS,witnessChainIntent,initializeWitnessChain,openWitnessChain} from './witness-chain.mjs';
const h=s=>createHash('sha256').update(s).digest('hex');
const keypair=()=>({ed:generateKeyPairSync('ed25519'),pq:generateKeyPairSync('ml-dsa-65')});
const payer=keypair(),witness=keypair();
const scope={deployment:h('test-deployment'),audience:h('test-witness-audience'),policyHash:h('witness-policy'),current:{principal:h('witness-authority'),keyEpoch:0,ed:witness.ed.publicKey,pq:witness.pq.publicKey}};
const fixture=t=>{const dir=mkdtempSync(join(tmpdir(),'zv-witness-chain-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));const path=join(dir,'witness.db'),outbox=join(dir,'outbox.db');initializeWitnessChain(path,scope);initializeEpochOutbox(outbox,8);return {path,outbox};};
function step(sequence,previous,snapshotDigest,issuedAt=1000,expiresAt=5000){return {sequence,previous,snapshotDigest,issuedAt,expiresAt};}
function sign(s,k=witness,ctx=scope){return issueEpoch(witnessChainIntent(ctx,s),k.ed.privateKey,k.pq.privateKey);}
function add(outbox,n){const i={domain:DOMAIN_V2,deployment:scope.deployment,audience:h('payer-audience'),principal:h('payer'),keyID:issuerID(payer.ed.publicKey,payer.pq.publicKey),keyEpoch:0,policyHash:h('payer-policy'),actionHash:h('inert action'),nonce:h(n),issuedAt:1000,expiresAt:5000};const g=openEpochOutbox(outbox);try{assert.ok(g.accept(issueEpoch(i,payer.ed.privateKey,payer.pq.privateKey),{current:{principal:i.principal,keyEpoch:0,ed:payer.ed.publicKey,pq:payer.pq.publicKey},expected:i,now:2000}));}finally{g.close();}}
test('fresh database denies missing head, then persists signed sequence and detects outbox-only rollback',t=>{
 const {path,outbox}=fixture(t);let w=openWitnessChain(path,scope);
 assert.equal(w.latest(2000),null);assert.equal(w.matchesOutbox(outbox,2000),false);
 const a=step(1,GENESIS,epochOutboxCommitment(outbox).digest);
 assert.equal(w.advance(a,sign(a),2000),true);const head=w.latest(2000);assert.equal(w.matchesOutbox(outbox,2000),true);
 copyFileSync(outbox,outbox+'.old');add(outbox,'first');assert.equal(w.matchesOutbox(outbox,2000),false);
 const b=step(2,head.actionHash,epochOutboxCommitment(outbox).digest);
 assert.equal(w.advance(b,sign(b),2001),true);w.close();
 w=openWitnessChain(path,scope);try{assert.equal(w.latest(2002).sequence,2);assert.equal(w.matchesOutbox(outbox,2002),true);copyFileSync(outbox+'.old',outbox);assert.equal(w.matchesOutbox(outbox,2002),false);assert.equal(w.advance(a,sign(a),2002),false);}finally{w.close();}
});
test('stale predecessor, skipped sequence, changed scope, invalid signature and expired receipt fail closed',t=>{
 const {path,outbox}=fixture(t),w=openWitnessChain(path,scope),a=step(1,GENESIS,epochOutboxCommitment(outbox).digest);
 try{
 assert.equal(w.advance(a,sign(a),5000),false);assert.equal(w.advance({...a,snapshotDigest:h('tampered')},sign(a),2000),false);
 const wrong={...scope,current:{...scope.current,ed:payer.ed.publicKey,pq:payer.pq.publicKey}};
 assert.equal(w.advance(a,sign(a,payer,wrong),2000),false);
 assert.equal(w.advance(a,sign(a),2000),true);
 const head=w.latest(2000),skip=step(3,head.actionHash,h('x')),stale=step(2,h('wrong'),h('x'));
 assert.equal(w.advance(skip,sign(skip),2000),false);assert.equal(w.advance(stale,sign(stale),2000),false);
 const b=step(2,head.actionHash,h('x'));assert.equal(w.advance(b,sign(b),1999),false);assert.equal(w.latest(1999),null);assert.equal(w.latest(5000),null);
 assert.throws(()=>openWitnessChain(path,{...scope,policyHash:h('other')}),/scope mismatch/);
 }finally{w.close();}
});
test('expired head can be renewed by next correctly signed successor, not by old witness',t=>{
 const {path,outbox}=fixture(t),w=openWitnessChain(path,scope),a=step(1,GENESIS,epochOutboxCommitment(outbox).digest);
 try{assert.ok(w.advance(a,sign(a),2000));const head=w.latest(2000);assert.equal(w.latest(6000),null);
 const b=step(2,head.actionHash,a.snapshotDigest,6000,9000);assert.ok(w.advance(b,sign(b),6000));assert.equal(w.latest(6000).sequence,2);assert.equal(w.matchesOutbox(outbox,6000),true);}finally{w.close();}
});
test('injected database write failure keeps the last authenticated head',t=>{
 const {path,outbox}=fixture(t),w=openWitnessChain(path,scope),a=step(1,GENESIS,epochOutboxCommitment(outbox).digest);
 try{assert.ok(w.advance(a,sign(a),2000));const old=w.latest(2000),b=step(2,old.actionHash,h('next'));const db=new DatabaseSync(path);
 db.exec("CREATE TRIGGER abort_head BEFORE UPDATE ON head BEGIN SELECT RAISE(ABORT,'injected'); END");db.close();
 assert.throws(()=>w.advance(b,sign(b),2001),/injected/);assert.deepEqual(w.latest(2001),old);}finally{w.close();}
});
test('two independent writers with the same predecessor can advance only once',async t=>{
 const {path,outbox}=fixture(t),w=openWitnessChain(path,scope),a=step(1,GENESIS,epochOutboxCommitment(outbox).digest);
 assert.ok(w.advance(a,sign(a),2000));const old=w.latest(2000);w.close();
 const module=new URL('./witness-chain.mjs',import.meta.url).href;
 const code=`const {parentPort,workerData}=require('node:worker_threads');(async()=>{const {openWitnessChain}=await import(workerData.module);const w=openWitnessChain(workerData.path,workerData.scope);try{parentPort.postMessage(w.advance(workerData.step,workerData.receipt,2001));}finally{w.close();}})().catch(e=>{throw e;});`;
 const variants=[step(2,old.actionHash,h('a')),step(2,old.actionHash,h('b'))];
 const results=await Promise.all(variants.map(s=>new Promise((resolve,reject)=>{const worker=new Worker(code,{eval:true,workerData:{path,scope,module,step:s,receipt:sign(s)}});worker.on('message',resolve);worker.on('error',reject);worker.on('exit',c=>{if(c!==0)reject(Error('worker exit '+c));});})));
 assert.equal(results.filter(Boolean).length,1);const g=openWitnessChain(path,scope);try{assert.equal(g.latest(2001).sequence,2);assert.equal(g.latest(2001).snapshotDigest,variants[results.indexOf(true)].snapshotDigest);}finally{g.close();}
});
test('edited persisted snapshot metadata is rejected even when signatures remain unchanged',t=>{
 const {path,outbox}=fixture(t),w=openWitnessChain(path,scope),a=step(1,GENESIS,epochOutboxCommitment(outbox).digest);
 try{assert.ok(w.advance(a,sign(a),2000));const db=new DatabaseSync(path);db.prepare('UPDATE head SET snapshot_digest=? WHERE id=1').run(h('altered'));db.close();assert.equal(w.latest(2000),null);assert.equal(w.matchesOutbox(outbox,2000),false);}finally{w.close();}
});

// This deliberately demonstrates the limit of a single independently trusted storage domain.
test('limitation: restoring both databases defeats local-only freshness',t=>{
 const {path,outbox}=fixture(t);let w=openWitnessChain(path,scope);
 const a=step(1,GENESIS,epochOutboxCommitment(outbox).digest);assert.ok(w.advance(a,sign(a),2000));const old=w.latest(2000);w.close();
 copyFileSync(path,path+'.old');copyFileSync(outbox,outbox+'.old');
 add(outbox,'first');w=openWitnessChain(path,scope);const b=step(2,old.actionHash,epochOutboxCommitment(outbox).digest);assert.ok(w.advance(b,sign(b),2001));w.close();
 copyFileSync(path+'.old',path);copyFileSync(outbox+'.old',outbox);
 w=openWitnessChain(path,scope);try{assert.equal(w.latest(2002).sequence,1);assert.equal(w.matchesOutbox(outbox,2002),true);}finally{w.close();}
});
