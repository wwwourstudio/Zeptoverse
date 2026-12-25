import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,copyFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {Worker} from 'node:worker_threads';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,issueEpoch,encodeEpochWire} from './epoch-receipt.mjs';
import {initializeEpochOutbox,openEpochOutbox} from './epoch-outbox.mjs';
import {captureTransitionSnapshot,snapshotDigest} from './epoch-transition.mjs';
import {transitionApprovalIntents,verifyTransitionApprovals} from './transition-approval.mjs';
import {initializeVerifiedTransitionHead,openVerifiedTransitionHead} from './verified-transition-head.mjs';

const h=x=>createHash('sha256').update(x).digest('hex'),keys=()=>({ed:generateKeyPairSync('ed25519'),pq:generateKeyPairSync('ml-dsa-65')});
const P=keys(),W=keys(),A=keys();
const scope=(name,k)=>({deployment:h('deploy'),audience:h(name+' audience'),policyHash:h(name+' policy'),current:{principal:h(name),keyEpoch:0,ed:k.ed.publicKey,pq:k.pq.publicKey}});
const ps=scope('payer',P),ws=scope('witness',W),as=scope('anchor',A);
const wire=(i,k)=>encodeEpochWire(issueEpoch(i,k.ed.privateKey,k.pq.privateKey));
function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'zv-verified-head-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const outbox=join(dir,'outbox.db'),witness=join(dir,'w.db'),anchor=join(dir,'a.db');
 initializeEpochOutbox(outbox,12);
 const genesis=snapshotDigest(captureTransitionSnapshot(outbox)),head={sequence:0,actionHash:'0'.repeat(64),snapshotDigest:genesis};
 initializeVerifiedTransitionHead(witness,'witness',ws,as,genesis);initializeVerifiedTransitionHead(anchor,'anchor',ws,as,genesis);
 const open=role=>openVerifiedTransitionHead(role==='witness'?witness:anchor,role,ws,as,genesis);
 const latest=(role,now=202)=>{const x=open(role);try{return x.latest(now);}finally{x.close();}};
 const advance=(role,f,change={},context=f.payerContext)=>{const x=open(role);try{return x.advance({...f.step,...change},context);}finally{x.close();}};
 return {dir,outbox,witness,anchor,genesis,head,open,latest,advance};
}
function append(f,head,nonce,now){
 const prior=captureTransitionSnapshot(f.outbox),intent={domain:DOMAIN_V2,deployment:ps.deployment,audience:ps.audience,principal:ps.current.principal,keyEpoch:0,keyID:issuerID(ps.current.ed,ps.current.pq),policyHash:ps.policyHash,actionHash:h('inert '+nonce),nonce:h(nonce),issuedAt:100,expiresAt:900};
 const receipt=issueEpoch(intent,P.ed.privateKey,P.pq.privateKey),payerContext={current:ps.current,expected:intent,now};
 const db=openEpochOutbox(f.outbox);try{assert.ok(db.accept(receipt,payerContext));}finally{db.close();}
 const step={prior,receiptWire:encodeEpochWire(receipt),nextDigest:snapshotDigest(captureTransitionSnapshot(f.outbox)),issuedAt:now+1,expiresAt:now+150,now:now+2};
 const args={...step,head,payerContext,witnessScope:ws,anchorScope:as},i=transitionApprovalIntents(args);
 step.witnessWire=wire(i.witness,W);step.anchorWire=wire(i.anchor,A);
 const pin=verifyTransitionApprovals({...args,witnessWire:step.witnessWire,anchorWire:step.anchorWire});
 return {step,payerContext,pin:{sequence:pin.sequence,actionHash:pin.actionHash,snapshotDigest:pin.snapshotDigest}};
}
test('both role-pinned stores independently commit the same verified append and recheck on reopen',t=>{
 const f=fixture(t);assert.equal(f.latest('witness'),null);assert.equal(f.latest('anchor'),null);
 const a=append(f,f.head,'first',200);assert.equal(f.advance('witness',a),true);assert.equal(f.latest('anchor'),null);
 assert.equal(f.advance('anchor',a),true);
 for(const role of ['witness','anchor']){
  assert.deepEqual(f.latest(role),a.pin);assert.equal(f.latest(role,201),null);assert.equal(f.latest(role,350),null);
  assert.equal(f.advance(role,a),false);
 }
 const b=append(f,a.pin,'second',250);
 for(const role of ['witness','anchor']){assert.equal(f.advance(role,b),true);assert.deepEqual(f.latest(role,252),b.pin);}
 assert.throws(()=>openVerifiedTransitionHead(f.witness,'anchor',ws,as,f.genesis),/scope mismatch/);
 assert.throws(()=>openVerifiedTransitionHead(f.witness,'witness',ws,as,h('other genesis')),/scope mismatch/);
});
test('both stores deny unverified, swapped, altered or stale inputs without advancing durable head',t=>{
 const f=fixture(t),a=append(f,f.head,'first',200);
 for(const role of ['witness','anchor']){
  for(const change of [{nextDigest:h('fake')},{receiptWire:Buffer.from('bad')},{anchorWire:a.step.witnessWire},{witnessWire:a.step.anchorWire},{now:350},{head:f.head},{prior:{...a.step.prior,cap:11}}]){
   assert.equal(f.advance(role,a,change),false);assert.equal(f.latest(role),null);
  }
  assert.equal(f.advance(role,a,{}, {...a.payerContext,now:199}),false);
  assert.equal(f.advance(role,a),true);
 }
 const b=append(f,a.pin,'second',250);
 // Actual approvals are valid for b against a only. Roll one role back to
 // an older genesis database and show it cannot admit a successor to a.
 const fresh=join(f.dir,'new-w.db');initializeVerifiedTransitionHead(fresh,'witness',ws,as,f.genesis);
 const x=openVerifiedTransitionHead(fresh,'witness',ws,as,f.genesis);try{assert.equal(x.advance(b.step,b.payerContext),false);assert.equal(x.latest(252),null);}finally{x.close();}
 for(const role of ['witness','anchor'])assert.deepEqual(f.latest(role,252),a.pin);
});
test('SQL write failure rolls back atomically and persistent tampering fails closed',t=>{
 const f=fixture(t),a=append(f,f.head,'first',200);
 for(const role of ['witness','anchor'])assert.equal(f.advance(role,a),true);
 const b=append(f,a.pin,'second',250);
 for(const role of ['witness','anchor']){
  const path=role==='witness'?f.witness:f.anchor,d=new DatabaseSync(path);try{d.exec("CREATE TRIGGER no_head BEFORE UPDATE ON head BEGIN SELECT RAISE(ABORT,'injected'); END;");}finally{d.close();}
  assert.throws(()=>f.advance(role,b),/injected/);assert.deepEqual(f.latest(role,252),a.pin);
  const d2=new DatabaseSync(path);try{d2.exec('DROP TRIGGER no_head');d2.prepare('UPDATE head SET snapshot_digest=?').run(h('tampered'));}finally{d2.close();}
  assert.equal(f.latest(role,252),null);assert.throws(()=>f.advance(role,b),/Corrupt/);
 }
});
test('independent local role stores do not constitute external rollback protection',t=>{
 const f=fixture(t),a=append(f,f.head,'first',200);
 for(const role of ['witness','anchor'])assert.equal(f.advance(role,a),true);
 const w=join(f.dir,'older-w.db'),v=join(f.dir,'older-a.db');copyFileSync(f.witness,w);copyFileSync(f.anchor,v);
 const b=append(f,a.pin,'second',250);for(const role of ['witness','anchor'])assert.equal(f.advance(role,b),true);
 copyFileSync(w,f.witness);assert.deepEqual(f.latest('witness',252),a.pin);assert.deepEqual(f.latest('anchor',252),b.pin);
 copyFileSync(v,f.anchor);
 // Explicitly reproduce the fixture limitation: coordinated restore defeats
 // freshness until the independently retained newer head is consulted.
 assert.deepEqual(f.latest('witness',252),a.pin);assert.deepEqual(f.latest('anchor',252),a.pin);
});

test('two independent worker connections racing one predecessor admit exactly one transition per role',async t=>{
 const f=fixture(t),a=append(f,f.head,'first',200);
 const workerCode="const {parentPort,workerData:d}=require('node:worker_threads'); (async()=>{const {openVerifiedTransitionHead}=await import(d.module);const db=openVerifiedTransitionHead(d.path,d.role,d.ws,d.as,d.genesis);try{parentPort.postMessage(db.advance(d.step,d.context));}finally{db.close();}})().catch(e=>{throw e});";
 const race=(role)=>new Promise((resolve,reject)=>{
  const worker=new Worker(workerCode,{eval:true,workerData:{module:new URL('./verified-transition-head.mjs',import.meta.url).href,path:role==='witness'?f.witness:f.anchor,role,ws,as,genesis:f.genesis,step:a.step,context:a.payerContext}});
  worker.once('message',resolve);worker.once('error',reject);worker.once('exit',code=>{if(code!==0)reject(Error('Writer worker exited '+code));});
 });
 for(const role of ['witness','anchor']){
  const r=await Promise.all([race(role),race(role)]);assert.equal(r.filter(Boolean).length,1);assert.deepEqual(f.latest(role),a.pin);
 }
});
