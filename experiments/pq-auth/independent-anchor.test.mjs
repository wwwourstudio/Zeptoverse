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
import {initializeEpochOutbox} from './epoch-outbox.mjs';
import {epochOutboxCommitment} from './epoch-outbox-witness.mjs';
import {GENESIS,witnessChainIntent,initializeWitnessChain,openWitnessChain} from './witness-chain.mjs';
import {anchorApprovalIntent,initializeIndependentAnchor,openIndependentAnchor,stageAnchoredIntent,readAnchoredPending} from './independent-anchor.mjs';
const h=s=>createHash('sha256').update(s).digest('hex');
const keys=()=>({ed:generateKeyPairSync('ed25519'),pq:generateKeyPairSync('ml-dsa-65')});
const payer=keys(),witness=keys(),anchor=keys();
const scope=(name,k)=>({deployment:h('deployment'),audience:h(name+' audience'),policyHash:h(name+' policy'),current:{principal:h(name),keyEpoch:0,ed:k.ed.publicKey,pq:k.pq.publicKey}});
const witnessScope=scope('witness',witness),anchorScope=scope('independent anchor',anchor);
const signed=(i,k)=>issueEpoch(i,k.ed.privateKey,k.pq.privateKey);
function authorizeStep(proposal,issuedAt=1000,expiresAt=5000){
 const step={...proposal,issuedAt,expiresAt};
 const witnessReceipt=signed(witnessChainIntent(witnessScope,step),witness),witnessWire=encodeEpochWire(witnessReceipt);
 const anchorIntent=anchorApprovalIntent(anchorScope,witnessScope,step,witnessWire);
 const anchorWire=encodeEpochWire(signed(anchorIntent,anchor));
 return {step,witnessReceipt,witnessWire,anchorWire,anchorIntent};
}
function witnessAccept(f,x,now){
 const w=openWitnessChain(f.witnessPath,witnessScope);try{return w.advance(x.step,x.witnessReceipt,now);}finally{w.close();}
}
function anchorAccept(f,x,now){
 const a=openIndependentAnchor(f.anchorPath,anchorScope,witnessScope);try{return a.advance(x.step,x.witnessWire,x.anchorWire,now);}finally{a.close();}
}
function head(f,now=2000){const a=openIndependentAnchor(f.anchorPath,anchorScope,witnessScope);try{return a.latest(now);}finally{a.close();}}
function authorization(nonce,now=2000){
 const i={domain:DOMAIN_V2,deployment:witnessScope.deployment,audience:h('payer audience'),principal:h('payer'),keyEpoch:0,keyID:issuerID(payer.ed.publicKey,payer.pq.publicKey),policyHash:h('payer policy'),actionHash:h('inert:'+nonce),nonce:h(nonce),issuedAt:1000,expiresAt:5000};
 return {receipt:signed(i,payer),context:{current:{principal:i.principal,keyEpoch:0,ed:payer.ed.publicKey,pq:payer.pq.publicKey},expected:i,now}};
}
function fixture(t,initial=true){
 const dir=mkdtempSync(join(tmpdir(),'zv-independent-anchor-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const f={outboxPath:join(dir,'outbox.db'),witnessPath:join(dir,'witness.db'),anchorPath:join(dir,'anchor.db'),anchorScope,witnessScope};
 initializeEpochOutbox(f.outboxPath,8);initializeWitnessChain(f.witnessPath,witnessScope);initializeIndependentAnchor(f.anchorPath,anchorScope,witnessScope);
 const g=authorizeStep({sequence:1,previous:GENESIS,snapshotDigest:epochOutboxCommitment(f.outboxPath).digest});
 if(initial){assert.ok(witnessAccept(f,g,2000));assert.ok(anchorAccept(f,g,2000));}
 return {f,g};
}
const read=(f,now=2000)=>readAnchoredPending({...f,now});
test('independent anchor must authenticate the exact witness successor before pending becomes visible',t=>{
 const {f}=fixture(t);assert.deepEqual(read(f),{status:'ready',pending:[]});
 const staged=stageAnchoredIntent({...f,...authorization('one')});assert.equal(staged.status,'staged');
 assert.deepEqual(read(f),{status:'blocked'});
 const next=authorizeStep(staged.proposal);assert.ok(witnessAccept(f,next,2001));
 assert.deepEqual(read(f,2001),{status:'blocked'});
 assert.ok(anchorAccept(f,next,2001));
 const ready=read(f,2001);assert.equal(ready.status,'ready');assert.equal(ready.pending[0].id,staged.id);
 assert.equal(stageAnchoredIntent({...f,...authorization('one',2001)}).status,'rejected');
 assert.deepEqual(read({...f,pin:head(f,2001)},2001),{status:'blocked'});
});
test('two independently signed authorities required; wrong scope, wire and predecessor fail closed',t=>{
 const {f,g}=fixture(t,false);assert.deepEqual(read(f),{status:'blocked'});
 assert.ok(witnessAccept(f,g,2000));
 const wrong=encodeEpochWire(signed(witnessChainIntent(witnessScope,g.step),witness));
 assert.equal(anchorAccept(f,{...g,anchorWire:wrong},2000),false);
 assert.equal(anchorAccept(f,{...g,witnessWire:Buffer.concat([g.witnessWire,Buffer.from(' ')])},2000),false);
 assert.equal(anchorAccept(f,{...g,step:{...g.step,snapshotDigest:h('changed')}},2000),false);
 assert.equal(anchorAccept(f,g,5000),false);assert.ok(anchorAccept(f,g,2000));
 assert.equal(anchorAccept(f,g,2001),false);assert.equal(head(f,1999),null);
 const skip=authorizeStep({sequence:3,previous:head(f).actionHash,snapshotDigest:h('skip')});
 assert.equal(anchorAccept(f,skip,2001),false);
 assert.throws(()=>openIndependentAnchor(f.anchorPath,{...anchorScope,current:{...anchorScope.current,ed:witness.ed.publicKey}},witnessScope),/distinct/);
 assert.throws(()=>openIndependentAnchor(f.anchorPath,{...anchorScope,policyHash:h('changed')},witnessScope),/scope mismatch/);
 assert.deepEqual(read({...f,anchorPath:f.witnessPath}),{status:'blocked'});
});
test('restoring both local stores fails against independently retained anchor, triple rollback limitation reproduced',t=>{
 const {f}=fixture(t);
 for(const p of [f.outboxPath,f.witnessPath,f.anchorPath])copyFileSync(p,p+'.old');
 const staged=stageAnchoredIntent({...f,...authorization('one')});const next=authorizeStep(staged.proposal);
 assert.ok(witnessAccept(f,next,2001));assert.ok(anchorAccept(f,next,2001));assert.equal(head(f,2001).sequence,2);
 for(const p of [f.outboxPath,f.witnessPath])copyFileSync(p+'.old',p);
 assert.deepEqual(read(f,2002),{status:'blocked'});
 assert.deepEqual(stageAnchoredIntent({...f,...authorization('new',2002)}),{status:'blocked'});
 // The fixture cannot protect against rolling back its independent store as well.
 copyFileSync(f.anchorPath+'.old',f.anchorPath);
 assert.deepEqual(read(f,2002),{status:'ready',pending:[]});
});
test('anchor expiry and corrupt signed head fail closed; correctly signed successor can renew',t=>{
 const {f}=fixture(t);const prev=head(f);
 assert.deepEqual(read(f,5000),{status:'blocked'});
 const n=authorizeStep({sequence:2,previous:prev.actionHash,snapshotDigest:prev.snapshotDigest},6000,8000);
 assert.ok(witnessAccept(f,n,6000));assert.ok(anchorAccept(f,n,6000));assert.deepEqual(read(f,6000),{status:'ready',pending:[]});
 const db=new DatabaseSync(f.anchorPath);db.prepare('UPDATE head SET snapshot_digest=? WHERE id=1').run(h('tamper'));db.close();
 assert.equal(head(f,6000),null);assert.deepEqual(read(f,6000),{status:'blocked'});
});
test('injected anchor commit failure leaves prior head and no early release',t=>{
 const {f}=fixture(t),prior=head(f);
 const staged=stageAnchoredIntent({...f,...authorization('one')});const next=authorizeStep(staged.proposal);assert.ok(witnessAccept(f,next,2001));
 const db=new DatabaseSync(f.anchorPath);db.exec("CREATE TRIGGER reject_update BEFORE UPDATE ON head BEGIN SELECT RAISE(ABORT,'injected'); END");db.close();
 assert.throws(()=>anchorAccept(f,next,2001),/injected/);assert.deepEqual(head(f,2001),prior);assert.deepEqual(read(f,2001),{status:'blocked'});
});
test('two competing independent anchor writers at same retained predecessor: one winner',async t=>{
 const {f}=fixture(t),prev=head(f);
 const x=[authorizeStep({sequence:2,previous:prev.actionHash,snapshotDigest:h('a')}),authorizeStep({sequence:2,previous:prev.actionHash,snapshotDigest:h('b')})];
 const mod=new URL('./independent-anchor.mjs',import.meta.url).href;
 const code=`const {parentPort,workerData}=require('node:worker_threads');(async()=>{const {openIndependentAnchor}=await import(workerData.mod);const d=openIndependentAnchor(workerData.f.anchorPath,workerData.f.anchorScope,workerData.f.witnessScope);try{parentPort.postMessage(d.advance(workerData.x.step,workerData.x.witnessWire,workerData.x.anchorWire,2001));}finally{d.close();}})().catch(e=>{throw e;});`;
 const out=await Promise.all(x.map(entry=>new Promise((yes,no)=>{const w=new Worker(code,{eval:true,workerData:{mod,f,x:entry}});w.on('message',yes);w.on('error',no);w.on('exit',n=>{if(n!==0)no(Error('worker '+n));});})));
 assert.equal(out.filter(Boolean).length,1);assert.equal(head(f,2001).snapshotDigest,x[out.indexOf(true)].step.snapshotDigest);
 // Independently authenticated anchor still cannot release divergent local witness/outbox.
 assert.deepEqual(read(f,2001),{status:'blocked'});
});
