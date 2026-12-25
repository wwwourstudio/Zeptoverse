import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,existsSync,readFileSync,writeFileSync,openSync,renameSync,symlinkSync,linkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {inspectStageRecoveryEvidence} from './stage-recovery-evidence.mjs';
import {reviewStageLock,releaseOwnedStageLock} from './stage-lock.mjs';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,issueEpoch,encodeEpochWire} from './epoch-receipt.mjs';
import {initializeEpochOutbox,openEpochOutbox} from './epoch-outbox.mjs';
import {captureTransitionSnapshot,snapshotDigest} from './epoch-transition.mjs';
import {transitionApprovalIntents,verifyTransitionApprovals} from './transition-approval.mjs';
import {externalPinReviewIntent,verifyExternalPinReview} from './external-pin-review.mjs';
import {initializeTestRepairAdmission,testRepairStageKey,testRepairAdmissionIntent,inspectTestRepairAdmission,testRepairReplaySnapshotIntent,verifyTestRepairReplaySnapshot,recordTestRepairIntentAfterReview,expectedTestRepairAdmissionTransition} from './test-repair-admission.mjs';
import {initializeTestIndependentIssuer,retainTestIndependentIssuerIntent,retainTestIndependentIssuerCheckpoint,readTestIndependentIssuer,expectedTestIndependentIssuerDispatchDigest} from './test-independent-issuer.mjs';
import {recordTestRepairSuccessorWithIndependentIssuer,reconcileTestRepairAcknowledgedIssuerHandoff,initializeTestRepairSuccessorCustody,reconcileTestRepairSuccessorCustody,recordTestRepairSuccessorAcknowledgement,testRepairSuccessorAckIntent,expectedTestRepairSuccessorHead,testRepairPreAckIntent,testRepairPreAckCheckpointIntent} from './test-successor-custody.mjs';
import {initializeVerifiedTransitionHead,openVerifiedTransitionHead} from './verified-transition-head.mjs';
import {readVerifiedTransitionPending} from './verified-transition-outbox.mjs';
import {stageVerifiedTransition,recoverVerifiedTransitionStage,finalizeVerifiedTransitionStage} from './verified-transition-staging.mjs';
import {withCooperativeFixtureLease} from './cooperative-fixture-lease.mjs';
import {withReviewWriterExclusion} from './review-writer-exclusion.mjs';
import {stoppedWriterReviewIntents} from './stopped-writer-review.mjs';
import {stageCooperativeTransition,recoverCooperativeTransition,finalizeCooperativeTransition,readCooperativeTransitionPending,reviewCooperativeTransitionStage,reviewExternallyAttestedCooperativeStage,recordCooperativeTestRepairIntent} from './cooperative-transition-fixture.mjs';

const h=x=>createHash('sha256').update(x).digest('hex'),keys=()=>({ed:generateKeyPairSync('ed25519'),pq:generateKeyPairSync('ml-dsa-65')});
const P=keys(),W=keys(),A=keys();
const scope=(name,k)=>({deployment:h('deploy'),audience:h(name+' audience'),policyHash:h(name+' policy'),current:{principal:h(name),keyEpoch:0,ed:k.ed.publicKey,pq:k.pq.publicKey}});
const ps=scope('payer',P),ws=scope('witness',W),as=scope('anchor',A);
const wire=(i,k)=>encodeEpochWire(issueEpoch(i,k.ed.privateKey,k.pq.privateKey));
const denied=x=>assert.deepEqual(x,{status:'blocked'});
function request(nonce,now=200,payer=ps,k=P){
 const intent={domain:DOMAIN_V2,deployment:payer.deployment,audience:payer.audience,principal:payer.current.principal,keyEpoch:payer.current.keyEpoch,keyID:issuerID(payer.current.ed,payer.current.pq),policyHash:payer.policyHash,actionHash:h('inert '+nonce),nonce:h(nonce),issuedAt:100,expiresAt:900};
 return {receiptWire:wire(intent,k),payerContext:{current:payer.current,expected:intent,now},now};
}
function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'zv-verified-stage-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const outboxPath=join(dir,'outbox.db'),witnessPath=join(dir,'w.db'),anchorPath=join(dir,'a.db');initializeEpochOutbox(outboxPath,12);
 const genesisDigest=snapshotDigest(captureTransitionSnapshot(outboxPath)),pin={sequence:0,actionHash:'0'.repeat(64),snapshotDigest:genesisDigest};
 initializeVerifiedTransitionHead(witnessPath,'witness',ws,as,genesisDigest);initializeVerifiedTransitionHead(anchorPath,'anchor',ws,as,genesisDigest);
 const common={outboxPath,witnessPath,anchorPath,witnessScope:ws,anchorScope:as,genesisDigest,pin},q={...common,...request('first')};
 const inspect=(role,now=202)=>{const x=openVerifiedTransitionHead(role==='witness'?witnessPath:anchorPath,role,ws,as,genesisDigest);try{return x.inspect(now);}finally{x.close();}};
 const read=(p,now=202)=>readVerifiedTransitionPending({...common,pin:p,now});
 return {q,common,dir,journal:outboxPath+'.transition-journal',outboxPath,witnessPath,anchorPath,pin,inspect,read};
}
function approvals(f,staged,now=202){
 assert.equal(staged.status,'staged');const {head,prior,nextDigest,receiptWire}=staged.proposal;
 const issuedAt=f.q.payerContext.now+1,expiresAt=issuedAt+149;
 const i=transitionApprovalIntents({head,prior,nextDigest,receiptWire,payerContext:f.q.payerContext,witnessScope:ws,anchorScope:as,issuedAt,expiresAt});
 return {...f.q,now,issuedAt,expiresAt,witnessWire:wire(i.witness,W),anchorWire:wire(i.anchor,A)};
}
function rows(path){return captureTransitionSnapshot(path).rows;}
function sql(path,s){const d=new DatabaseSync(path);try{d.exec(s);}finally{d.close();}}
test('journaled genesis stage is canonical and retry is idempotent; independently retained new pin still required',t=>{
 const f=fixture(t);assert.equal(f.inspect('witness').status,'genesis');
 const first=stageVerifiedTransition(f.q);assert.equal(first.status,'staged');assert.equal(rows(f.outboxPath).length,1);assert.ok(existsSync(f.journal));
 const second=stageVerifiedTransition({...f.q,now:201});assert.deepEqual(second,first);assert.equal(rows(f.outboxPath).length,1);
 denied(f.read(f.pin));
 const req=approvals(f,first),r=recoverVerifiedTransitionStage(req);assert.equal(r.status,'awaiting-retained-pin');
 assert.deepEqual(recoverVerifiedTransitionStage(req),r);assert.equal(f.inspect('witness').status,'ready');assert.equal(f.inspect('anchor').status,'ready');
 denied(f.read(f.pin));assert.equal(f.read(r.pin).pending[0].id,first.proposal.id);
 assert.deepEqual(recoverVerifiedTransitionStage({...req,pin:r.pin}),{status:'anchored',pin:r.pin});
 assert.ok(existsSync(f.journal));denied(stageVerifiedTransition({...f.common,pin:r.pin,...request('second',260)}));
});
test('failure before the append leaves durable journal; same-time retry can safely append once',t=>{
 const f=fixture(t);sql(f.outboxPath,"CREATE TRIGGER fail_append BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT,'injected'); END;");
 denied(stageVerifiedTransition(f.q));assert.ok(existsSync(f.journal));assert.equal(rows(f.outboxPath).length,0);const saved=readFileSync(f.journal);
 sql(f.outboxPath,'DROP TRIGGER fail_append');
 // Wall-clock moved before acceptance: do not backdate a fresh append.
 denied(stageVerifiedTransition({...f.q,now:201}));assert.equal(rows(f.outboxPath).length,0);
 const ok=stageVerifiedTransition(f.q);assert.equal(ok.status,'staged');assert.equal(rows(f.outboxPath).length,1);assert.deepEqual(readFileSync(f.journal),saved);
 denied(stageVerifiedTransition({...f.common,...request('different')}));assert.equal(rows(f.outboxPath).length,1);
});
test('partial role commit recovers only with the exact dual approvals, without replaying an already advanced role',t=>{
 const f=fixture(t),staged=stageVerifiedTransition(f.q),req=approvals(f,staged);
 sql(f.anchorPath,"CREATE TRIGGER fail_role BEFORE INSERT ON head BEGIN SELECT RAISE(ABORT,'injected'); END;");
 denied(recoverVerifiedTransitionStage(req));const first=f.inspect('witness');assert.equal(first.status,'ready');assert.equal(f.inspect('anchor').status,'genesis');denied(f.read(first.pin));
 sql(f.anchorPath,'DROP TRIGGER fail_role');
 denied(recoverVerifiedTransitionStage({...req,pin:first.pin}));assert.equal(f.inspect('anchor').status,'genesis');
 denied(recoverVerifiedTransitionStage({...req,witnessWire:req.anchorWire}));assert.equal(f.inspect('anchor').status,'genesis');
 denied(recoverVerifiedTransitionStage({...req,now:350}));assert.equal(f.inspect('anchor').status,'genesis');
 const ok=recoverVerifiedTransitionStage(req);assert.deepEqual(ok,{status:'awaiting-retained-pin',pin:first.pin});assert.deepEqual(f.inspect('witness'),first);
 assert.equal(f.read(ok.pin).pending.length,1);assert.deepEqual(recoverVerifiedTransitionStage(req),ok);assert.equal(rows(f.outboxPath).length,1);
});
test('wrong scope, unauthenticated or mismatched receipts and invalid predecessor fail closed before journal creation',t=>{
 const f=fixture(t);
 denied(stageVerifiedTransition({...f.q,pin:{...f.pin,snapshotDigest:h('wrong')}}));
 denied(stageVerifiedTransition({...f.q,receiptWire:Buffer.from('invalid')}));
 denied(stageVerifiedTransition({...f.q,payerContext:{...f.q.payerContext,now:201}}));
 denied(stageVerifiedTransition({...f.common,...request('role as payer',200,ws,W)}));
 assert.equal(existsSync(f.journal),false);assert.equal(rows(f.outboxPath).length,0);
 // Expired/corrupt evidence must not masquerade as initialized empty genesis.
 sql(f.witnessPath,"UPDATE settings SET scope='tamper'");
 denied(stageVerifiedTransition(f.q));assert.equal(existsSync(f.journal),false);
});
test('missing, corrupt or substituted journal and raw outbox mutation cannot trigger fresh append or recovery',t=>{
 const f=fixture(t),staged=stageVerifiedTransition(f.q),req=approvals(f,staged),journal=readFileSync(f.journal);
 writeFileSync(f.journal,'{}');
 denied(stageVerifiedTransition(f.q));denied(recoverVerifiedTransitionStage(req));
 writeFileSync(f.journal,journal);
 const edit=JSON.parse(journal.toString());edit.nextDigest=h('fake');writeFileSync(f.journal,JSON.stringify(edit));
 denied(recoverVerifiedTransitionStage(req));assert.equal(f.inspect('witness').status,'genesis');
 writeFileSync(f.journal,journal);
 const raw=openEpochOutbox(f.outboxPath);try{assert.equal(raw.acknowledgeTest(staged.proposal.id,h('inert ack')),true);}finally{raw.close();}
 denied(recoverVerifiedTransitionStage(req));denied(stageVerifiedTransition(f.q));
 assert.equal(rows(f.outboxPath).length,1);assert.equal(f.inspect('anchor').status,'genesis');
 rmSync(f.journal);denied(stageVerifiedTransition(f.q));assert.equal(existsSync(f.journal),false);denied(recoverVerifiedTransitionStage(req));
});
test('foreign stage lock is retained and no journal or append is created',t=>{
 const f=fixture(t),path=f.outboxPath+'.stage.lock';writeFileSync(path,'another writer',{flag:'wx'});
 denied(stageVerifiedTransition(f.q));assert.equal(readFileSync(path,'utf8'),'another writer');assert.equal(rows(f.outboxPath).length,0);assert.equal(existsSync(f.journal),false);
});

test('archive finalization preserves exact evidence, resumes archive-before-unlink and opens a second wrapper-only stage',t=>{
 const f=fixture(t),one=stageVerifiedTransition(f.q),a=approvals(f,one),r=recoverVerifiedTransitionStage(a),q={...a,pin:r.pin};
 const j=readFileSync(f.journal),path=f.journal+'.archive-'+r.pin.sequence+'-'+r.pin.actionHash;
 denied(finalizeVerifiedTransitionStage(a));assert.ok(existsSync(f.journal));assert.equal(existsSync(path),false);
 denied(finalizeVerifiedTransitionStage({...q,anchorWire:q.witnessWire}));
 assert.deepEqual(finalizeVerifiedTransitionStage(q),{status:'finalized',pin:r.pin});assert.equal(existsSync(f.journal),false);
 const archived=readFileSync(path),record=JSON.parse(archived);
 assert.equal(record.journal.id,one.proposal.id);assert.equal(record.witnessWire,q.witnessWire.toString('base64'));
 assert.deepEqual(finalizeVerifiedTransitionStage(q),{status:'finalized',pin:r.pin});
 // Model interruption after complete archive fsync but before active journal unlink.
 writeFileSync(f.journal,j,{flag:'wx'});assert.deepEqual(finalizeVerifiedTransitionStage(q),{status:'finalized',pin:r.pin});
 assert.deepEqual(readFileSync(path),archived);assert.equal(existsSync(f.journal),false);
 const second={...f.common,pin:r.pin,...request('second',260)};
 // No archive or corrupted evidence must not silently open another stage.
 rmSync(path);denied(stageVerifiedTransition(second));assert.equal(rows(f.outboxPath).length,1);
 writeFileSync(path,'{}',{flag:'wx'});denied(stageVerifiedTransition(second));assert.equal(rows(f.outboxPath).length,1);
 const forged={...record,witnessWire:record.anchorWire};writeFileSync(path,JSON.stringify(forged));
 denied(stageVerifiedTransition(second));assert.equal(rows(f.outboxPath).length,1);
 writeFileSync(path,archived);
 const two=stageVerifiedTransition(second);assert.equal(two.status,'staged');assert.equal(rows(f.outboxPath).length,2);
 denied(finalizeVerifiedTransitionStage(q)); // old pin cannot close the new journal
 const a2=approvals({...f,q:second},two,262),r2=recoverVerifiedTransitionStage(a2);assert.equal(r2.status,'awaiting-retained-pin');
 const q2={...a2,pin:r2.pin};assert.deepEqual(finalizeVerifiedTransitionStage(q2),{status:'finalized',pin:r2.pin});
 assert.equal(f.read(r2.pin,262).pending.length,2);assert.deepEqual(readFileSync(path),archived);
 assert.equal(existsSync(f.journal+'.archive-'+r2.pin.sequence+'-'+r2.pin.actionHash),true);
});
test('conflicting or truncated archive and stale or foreign finalization never overwrite evidence',t=>{
 const f=fixture(t),s=stageVerifiedTransition(f.q),a=approvals(f,s),r=recoverVerifiedTransitionStage(a),q={...a,pin:r.pin};
 const path=f.journal+'.archive-'+r.pin.sequence+'-'+r.pin.actionHash,j=readFileSync(f.journal);
 writeFileSync(path,'{"truncated":',{flag:'wx'});denied(finalizeVerifiedTransitionStage(q));assert.equal(readFileSync(path,'utf8'),'{"truncated":');assert.deepEqual(readFileSync(f.journal),j);
 rmSync(path);writeFileSync(path,'{}',{flag:'wx'});denied(finalizeVerifiedTransitionStage(q));assert.equal(readFileSync(path,'utf8'),'{}');
 rmSync(path);denied(finalizeVerifiedTransitionStage({...q,now:350}));assert.equal(existsSync(path),false);
 const lock=f.outboxPath+'.stage.lock';writeFileSync(lock,'foreign',{flag:'wx'});denied(finalizeVerifiedTransitionStage(q));assert.equal(readFileSync(lock,'utf8'),'foreign');assert.deepEqual(readFileSync(f.journal),j);
 rmSync(lock);assert.equal(finalizeVerifiedTransitionStage(q).status,'finalized');
});

function crashAt(op,target,args){
 const serial=JSON.parse(JSON.stringify({...args,payerContext:undefined,witnessScope:undefined,anchorScope:undefined,receiptWire:undefined,witnessWire:undefined,anchorWire:undefined}));
 for(const role of ['payerContext','witnessScope','anchorScope']){
  const c=args[role].current,encode=k=>k.export({type:'spki',format:'der'}).toString('base64');
  serial[role]={...args[role],current:{...c,ed:encode(c.ed),pq:encode(c.pq)}};
 }
 for(const field of ['receiptWire','witnessWire','anchorWire'])if(args[field])serial[field]=Buffer.from(args[field]).toString('base64');
 const child=spawnSync(process.execPath,[fileURLToPath(new URL('./verified-transition-crash-child.mjs',import.meta.url))],{input:JSON.stringify({op,target,args:serial}),timeout:10000});
 assert.equal(child.error,undefined);assert.equal(child.signal,'SIGKILL',String(child.stderr));
}
test('actual killed child leaves durable journal and lock; explicit stopped-fixture review before exact resume',t=>{
 const f=fixture(t),path=f.outboxPath+'.stage.lock';
 crashAt('stage',f.journal,f.q);
 assert.equal(rows(f.outboxPath).length,0);assert.ok(existsSync(f.journal));
 const review=reviewStageLock(path);assert.equal(review.status,'review-required');
 denied(stageVerifiedTransition(f.q));assert.deepEqual(reviewStageLock(path),review);
 const evidence=inspectStageRecoveryEvidence({outboxPath:f.outboxPath}).evidence;
 assert.deepEqual(evidence.lock.identity,review.identity);
 assert.equal(evidence.journal.sha256,h(readFileSync(f.journal)));
 assert.equal(evidence.journal.format,'canonical-object-unverified');
 // Parent has reaped this known, isolated test child; no other writers exist.
 // This is manual fixture cleanup only, not production lock recovery.
 rmSync(path);assert.equal(stageVerifiedTransition(f.q).status,'staged');assert.equal(rows(f.outboxPath).length,1);
});
test('actual killed finalizer retains archive and active journal; exact resume after manual stopped-fixture review',t=>{
 const f=fixture(t),s=stageVerifiedTransition(f.q),a=approvals(f,s),r=recoverVerifiedTransitionStage(a),q={...a,pin:r.pin};
 const path=f.journal+'.archive-'+r.pin.sequence+'-'+r.pin.actionHash,lock=f.outboxPath+'.stage.lock';
 crashAt('finalize',path,q);assert.ok(existsSync(path));assert.ok(existsSync(f.journal));
 const archived=readFileSync(path),review=reviewStageLock(lock);assert.equal(review.status,'review-required');
 denied(finalizeVerifiedTransitionStage(q));assert.deepEqual(reviewStageLock(lock),review);
 const evidence=inspectStageRecoveryEvidence({outboxPath:f.outboxPath,archivePin:r.pin}).evidence;
 assert.deepEqual(evidence.lock.identity,review.identity);
 assert.equal(evidence.archive.sha256,h(archived));
 assert.equal(evidence.journal.format,'canonical-object-unverified');
 // Child reaped, isolated test only. Never auto-remove unknown writer's lock.
 rmSync(lock);assert.equal(finalizeVerifiedTransitionStage(q).status,'finalized');
 assert.equal(existsSync(f.journal),false);assert.deepEqual(readFileSync(path),archived);
});
test('lock release cannot remove a replacement already present at the original pathname',t=>{
 const f=fixture(t),path=f.outboxPath+'.stage.lock',fd=openSync(path,'wx',0o600);
 const own=reviewStageLock(path);renameSync(path,path+'.original');writeFileSync(path,'replacement',{flag:'wx'});
 const replacement=reviewStageLock(path);assert.notDeepEqual(own,replacement);
 assert.equal(releaseOwnedStageLock(path,fd),false);assert.deepEqual(reviewStageLock(path),replacement);
 assert.equal(readFileSync(path,'utf8'),'replacement');
});

test('named cooperative stage/recover/read/finalize share the same exclusive descriptor domain',t=>{
 const f=fixture(t);
 assert.deepEqual(withCooperativeFixtureLease(f.outboxPath,()=>{
   for(const op of [stageCooperativeTransition,recoverCooperativeTransition,finalizeCooperativeTransition,readCooperativeTransitionPending,reviewCooperativeTransitionStage,reviewExternallyAttestedCooperativeStage,recordCooperativeTestRepairIntent])denied(op(f.q));
   return {status:'checked'};
 }),{status:'checked'});
 assert.equal(rows(f.outboxPath).length,0);assert.equal(existsSync(f.journal),false);
 const s=stageCooperativeTransition(f.q);assert.equal(s.status,'staged');
 const q=approvals(f,s),r=recoverCooperativeTransition(q);assert.equal(r.status,'awaiting-retained-pin');
 assert.equal(readCooperativeTransitionPending({...f.common,pin:r.pin,now:202}).pending[0].id,s.proposal.id);
 assert.equal(finalizeCooperativeTransition({...q,pin:r.pin}).status,'finalized');
 assert.equal(existsSync(f.journal),false);
});
test('cooperative post-append interrupted review checks signed marker, full append proof, heads, pin and current snapshot without repair',async t=>{
 const f=fixture(t),s=stageCooperativeTransition(f.q),q=approvals(f,s),lock=f.outboxPath+'.stage.lock';
 const url=new URL('./cooperative-fixture-lease.mjs',import.meta.url).href;
 const child=spawnSync(process.execPath,['--input-type=module','-e',`import {withCooperativeFixtureLease as l} from ${JSON.stringify(url)};import {openSync,fstatSync,writeSync} from 'node:fs';const p=process.argv[1];l(p,()=>{const fd=openSync(p+'.stage.lock','wx',0o600);const st=fstatSync(fd,{bigint:true});writeSync(1,JSON.stringify({pid:process.pid,lockIdentity:{device:String(st.dev),inode:String(st.ino)}}));process.kill(process.pid,'SIGKILL');});`,f.outboxPath],{encoding:'utf8',timeout:10000});
 assert.equal(child.error,undefined);assert.equal(child.signal,'SIGKILL');const actual=JSON.parse(child.stdout);assert.equal(actual.pid,child.pid);
 const S=keys(),R=keys(),supervisorScope=scope('supervisor-test',S),reviewerScope=scope('reviewer-test',R);
 const review={outboxPath:f.outboxPath,writer:{fixtureId:h(f.dir),pid:child.pid,signal:child.signal,lockIdentity:actual.lockIdentity},supervisorScope,reviewerScope,issuedAt:201,expiresAt:300,now:202};
 const i=stoppedWriterReviewIntents(review),signed={...review,supervisorWire:wire(i.supervisor,S),reviewerWire:wire(i.reviewer,R)};
 const args={...q,review:signed};const watched=[f.outboxPath,f.witnessPath,f.anchorPath,f.journal,lock],before=watched.map(path=>readFileSync(path));
 assert.deepEqual(reviewCooperativeTransitionStage(args),{status:'verified-stage-review-only',digest:i.digest,roles:['prior','prior']});
 assert.deepEqual(watched.map(path=>readFileSync(path)),before);
 // Distinct sixth trusted public context, exact challenge and trusted time.
 const E=keys(),externalScope=scope('external-pin-clock-test',E),externalChallenge=h('independently supplied fixture challenge'),externalExpiresAt=250;
 const proof=verifyTransitionApprovals({...q,head:s.proposal.head,prior:s.proposal.prior,nextDigest:s.proposal.nextDigest});
 assert.ok(proof);
 const targetPin={sequence:proof.sequence,actionHash:proof.actionHash,snapshotDigest:proof.snapshotDigest};
 const ext={reviewDigest:i.digest,retainedPin:q.pin,targetPin,roles:['prior','prior'],challenge:externalChallenge,scope:externalScope,observedAt:q.now,expiresAt:externalExpiresAt};
 const signedExternal={...args,externalScope,externalChallenge,externalExpiresAt,externalWire:wire(externalPinReviewIntent(ext),E)};
 const result={status:'externally-attested-stage-review-only',digest:i.digest,roles:['prior','prior']};
 denied(reviewExternallyAttestedCooperativeStage(args));
 assert.deepEqual(reviewExternallyAttestedCooperativeStage(signedExternal),result);
 // No one-use claim: exact review may be repeated but never authorizes writes.
 assert.deepEqual(reviewExternallyAttestedCooperativeStage(signedExternal),result);
 for(const variant of [
   {...signedExternal,externalChallenge:h('different challenge')},
   {...signedExternal,externalScope:reviewerScope},
   {...signedExternal,externalScope:{...externalScope,deployment:h('foreign-deployment')}},
   {...signedExternal,externalWire:wire(externalPinReviewIntent({...ext,targetPin:{...targetPin,snapshotDigest:h('wrong target')}}),E)},
   {...signedExternal,externalWire:wire(externalPinReviewIntent({...ext,roles:['target','prior']}),E)},
   {...signedExternal,externalWire:wire(externalPinReviewIntent({...ext,observedAt:q.now-1}),E)},
   {...signedExternal,externalExpiresAt:q.now},
   {...signedExternal,externalWire:signed.supervisorWire}
 ])denied(reviewExternallyAttestedCooperativeStage(variant));
 // Even independently signed roles cannot be reused as the sixth trusted identity.
 const reused={...ext,scope:supervisorScope};
 denied(reviewExternallyAttestedCooperativeStage({...signedExternal,externalScope:supervisorScope,externalWire:wire(externalPinReviewIntent(reused),S)}));
 assert.deepEqual(watched.map(path=>readFileSync(path)),before);
 // Raw SQLite writers do not honor flock; each reserved writer slot must deny the review.
 for(const path of watched.slice(0,3)){
  const raw=new DatabaseSync(path);try{raw.exec('BEGIN IMMEDIATE');denied(reviewCooperativeTransitionStage(args));denied(reviewExternallyAttestedCooperativeStage(signedExternal));}finally{raw.exec('ROLLBACK');raw.close();}
  assert.deepEqual(watched.map(path=>readFileSync(path)),before);
 }
 denied(recoverCooperativeTransition(q));assert.deepEqual(watched.map(path=>readFileSync(path)),before);
 denied(reviewCooperativeTransitionStage({...args,witnessWire:q.anchorWire}));
 denied(reviewCooperativeTransitionStage({...args,pin:{...q.pin,snapshotDigest:h('wrong retained pin')}}));
 denied(reviewCooperativeTransitionStage({...args,review:{...signed,reviewerWire:signed.supervisorWire}}));
 denied(reviewCooperativeTransitionStage({...args,review:{...signed,now:203}}));
 // Exact signed review cannot validate altered (even canonical) journal bytes.
 const j=JSON.parse(before[3]);writeFileSync(f.journal,JSON.stringify({...j,id:h('fake')}));
 denied(reviewCooperativeTransitionStage(args));denied(reviewExternallyAttestedCooperativeStage(signedExternal));assert.equal(JSON.parse(readFileSync(f.journal)).id,h('fake'));
 writeFileSync(f.journal,before[3]);assert.deepEqual(reviewCooperativeTransitionStage(args),{status:'verified-stage-review-only',digest:i.digest,roles:['prior','prior']});
 assert.ok(existsSync(lock));assert.deepEqual(watched.map(path=>readFileSync(path)),before);
 // Independently pinned seventh signer. Explicit test-only consumption
 // ledger must exist, with no write or authority in the old review paths.
 const K=keys(),repairScope=scope('independent-repair-test',K),paths=watched.slice(0,3);
 const stageKey=testRepairStageKey({paths,stagedId:s.proposal.id,targetPin});
 const repairChallenge=h('fresh independent repair challenge'),repairExpiresAt=q.now+20;
 const repair={stageKey,reviewDigest:i.digest,retainedPin:q.pin,targetPin,roles:['prior','prior'],
   externalWire:signedExternal.externalWire,externalChallenge,externalExpiresAt,repairChallenge,scope:repairScope,observedAt:q.now,expiresAt:repairExpiresAt};
 const repairWire=wire(testRepairAdmissionIntent(repair),K);
 let rargs={...signedExternal,repairScope,repairChallenge,repairExpiresAt,repairWire};
 const ledger=f.outboxPath+'.test-repair-admission.sqlite';
 denied(recordCooperativeTestRepairIntent(rargs));assert.equal(existsSync(ledger),false);
 const pinKeys=keys(),pinScope=scope('independent-replay-pin',pinKeys);
 initializeTestRepairAdmission({paths,scope:repairScope,externalScope,pinScope,cap:2});
 assert.throws(()=>initializeTestRepairAdmission({paths,scope:repairScope,externalScope,pinScope,cap:2}));
 const inspectLedger=()=>{const db=new DatabaseSync(ledger,{readOnly:true});try{return db.prepare('SELECT * FROM consumed').all();}finally{db.close();}};
 const snapshotArgs={paths,scope:repairScope,externalScope,pinScope};
 const initialSnapshot=inspectTestRepairAdmission(snapshotArgs);
 assert.equal(initialSnapshot.status,'verified-local-replay-snapshot-only');assert.equal(initialSnapshot.count,0);
 const initialLedger=readFileSync(ledger);
 const ackKeys=keys(),ackScope=scope('independent-successor-ack',ackKeys),custodyPath=paths[0]+'.test-successor-custody.sqlite';
 const issuerKeys=keys(),issuerScope=scope('independent dispatch witness',issuerKeys);
 const custodyArgs={...snapshotArgs,ackScope,custodyPath,issuerScope};
 const initCustody=initializeTestRepairSuccessorCustody(custodyArgs);assert.equal(initCustody.status,'test-only-successor-acknowledged');
 const genesisHead=initCustody.head;
 denied(recordCooperativeTestRepairIntent(rargs)); // missing independent pin
 const replayPinChallenge=h('independent predecessor pin challenge'),replayPinExpiresAt=q.now+20;
 const replayPinWire=wire(testRepairReplaySnapshotIntent({snapshot:initialSnapshot,pinScope,challenge:replayPinChallenge,observedAt:q.now,expiresAt:replayPinExpiresAt}),pinKeys);
 rargs={...rargs,replayPinScope:pinScope,replayPinChallenge,replayPinObservedAt:q.now,replayPinExpiresAt,replayPinWire};
 denied(recordCooperativeTestRepairIntent(rargs)); // even valid replay pin without custody
 rargs={...rargs,successorAckScope:ackScope,successorCustodyPath:custodyPath,expectedSuccessorHeadDigest:genesisHead.digest,issuerScope};
 const prospective=expectedTestRepairAdmissionTransition({...custodyArgs,...repair,paths,stagedId:s.proposal.id,wire:repairWire,predecessor:initialSnapshot,now:q.now,pinChallenge:replayPinChallenge,pinExpiresAt:replayPinExpiresAt,pinObservedAt:q.now,pinWire:replayPinWire});
 assert.equal(prospective.status,'test-only-prospective-admission-transition');
 const pre={transition:prospective.transition,head:genesisHead,challenge:h('dispatch intent'),observedAt:q.now,expiresAt:q.now+10};const dispatchIntent={...pre,wire:wire(testRepairPreAckIntent({...pre,issuerScope}),issuerKeys)};
 const cp={challenge:h('dispatch checkpoint'),observedAt:q.now,expiresAt:q.now+5};const dispatchCheckpoint={...cp,wire:wire(testRepairPreAckCheckpointIntent({...cp,intent:dispatchIntent,issuerScope,expectedHeadDigest:genesisHead.digest,progressFloor:'intent-retained'}),issuerKeys)};rargs={...rargs,dispatchIntent,dispatchCheckpoint};const initialCustody=readFileSync(custodyPath);
 denied(recordCooperativeTestRepairIntent(rargs)); // signed bytes alone no longer authorize named wrapper
 const issuerPath=paths[0]+'.test-independent-issuer.sqlite',issuerArgs={issuerPath,issuerScope,initialHeadDigest:genesisHead.digest};
 const issuerGenesis=initializeTestIndependentIssuer(issuerArgs);assert.equal(issuerGenesis.count,0);
 const issuerIntent=retainTestIndependentIssuerIntent({...issuerArgs,expectedDigest:issuerGenesis.digest,now:q.now,intent:dispatchIntent});
 const issuerRetained=retainTestIndependentIssuerCheckpoint({...issuerArgs,expectedDigest:issuerIntent.digest,now:q.now,checkpoint:{...dispatchCheckpoint,progressFloor:'intent-retained'}});
 assert.equal(issuerRetained.count,2);
 const initialIssuer=readFileSync(issuerPath);
 const issuerDispatchDigest=expectedTestIndependentIssuerDispatchDigest({expectedDigest:issuerRetained.digest,count:issuerRetained.count,intent:dispatchIntent,checkpoint:{...dispatchCheckpoint,progressFloor:'intent-retained'},now:q.now});
 rargs={...rargs,issuerPath,issuerInitialHeadDigest:genesisHead.digest,expectedIssuerDigest:issuerRetained.digest,issuerChallenge:cp.challenge};
 denied(recordCooperativeTestRepairIntent({...rargs,expectedIssuerDigest:issuerIntent.digest}));
 const issuerWriter=new DatabaseSync(issuerPath);try{issuerWriter.exec('BEGIN IMMEDIATE');denied(recordCooperativeTestRepairIntent(rargs));}finally{issuerWriter.exec('ROLLBACK');issuerWriter.close();}

 for(const bad of [{...rargs,successorAckScope:reviewerScope},{...rargs,successorAckScope:repairScope},{...rargs,expectedSuccessorHeadDigest:h('foreign head')},{...rargs,successorCustodyPath:custodyPath+'.missing'}])denied(recordCooperativeTestRepairIntent(bad));
 const custodyWriter=new DatabaseSync(custodyPath);try{custodyWriter.exec('BEGIN IMMEDIATE');denied(recordCooperativeTestRepairIntent(rargs));}finally{custodyWriter.exec('ROLLBACK');custodyWriter.close();}
 assert.equal(reconcileTestRepairSuccessorCustody({...custodyArgs,expectedHeadDigest:genesisHead.digest,now:q.now}).status,'test-only-successor-acknowledged');
 for(const bad of [{...rargs,replayPinScope:reviewerScope},{...rargs,replayPinScope:repairScope},
 {...rargs,replayPinObservedAt:q.now-1},{...rargs,replayPinChallenge:repairChallenge},{...rargs,replayPinChallenge:externalChallenge},
 {...rargs,replayPinChallenge:h('wrong pin challenge')},{...rargs,replayPinExpiresAt:q.now},{...rargs,replayPinWire:repairWire}])denied(recordCooperativeTestRepairIntent(bad));
 assert.equal(inspectLedger().length,0);
 // Old review cannot consume even when handed a valid repair signature.
 assert.deepEqual(reviewExternallyAttestedCooperativeStage(rargs),result);assert.equal(inspectLedger().length,0);
 for(const variant of [
  signedExternal,{...rargs,repairChallenge:externalChallenge},{...rargs,repairChallenge:h('wrong challenge')},
  {...rargs,repairExpiresAt:q.now},{...rargs,repairExpiresAt:externalExpiresAt+1},{...rargs,repairWire:signedExternal.externalWire},
  {...rargs,externalWire:signed.supervisorWire},{...rargs,repairScope:{...repairScope,deployment:h('foreign')}},
  {...rargs,repairScope:reviewerScope}, {...rargs,repairWire:wire(testRepairAdmissionIntent({...repair,stageKey:h('foreign stage')}),K)},
  {...rargs,repairWire:wire(testRepairAdmissionIntent({...repair,roles:['target','prior']}),K)}
 ])denied(recordCooperativeTestRepairIntent(variant));
 const reusedRepairScope={...repair,scope:supervisorScope};
 denied(recordCooperativeTestRepairIntent({...rargs,repairScope:supervisorScope,repairWire:wire(testRepairAdmissionIntent(reusedRepairScope),S)}));
 const aliasedKeys=scope('different-name-same-supervisor-keys',S);
 denied(recordCooperativeTestRepairIntent({...rargs,repairScope:aliasedKeys,repairWire:wire(testRepairAdmissionIntent({...repair,scope:aliasedKeys}),S)}));
 assert.equal(inspectLedger().length,0);assert.deepEqual(watched.map(path=>readFileSync(path)),before);
 for(const path of paths){
  const raw=new DatabaseSync(path);try{raw.exec('BEGIN IMMEDIATE');denied(recordCooperativeTestRepairIntent(rargs));}finally{raw.exec('ROLLBACK');raw.close();}
 }
 // Aliased ledger path must never be accepted or opened as a protected DB.
 const oldLedger=ledger+'.retained';renameSync(ledger,oldLedger);symlinkSync(f.outboxPath,ledger);denied(recordCooperativeTestRepairIntent(rargs));rmSync(ledger);
 linkSync(oldLedger,ledger);denied(recordCooperativeTestRepairIntent(rargs));rmSync(ledger);renameSync(oldLedger,ledger);
 const rawLedger=new DatabaseSync(ledger);try{rawLedger.exec('BEGIN IMMEDIATE');denied(recordCooperativeTestRepairIntent(rargs));}finally{rawLedger.exec('ROLLBACK');rawLedger.close();}
 assert.equal(inspectLedger().length,0);
 const side=ledger+'-journal';writeFileSync(side,'partial ambiguous evidence');denied(recordCooperativeTestRepairIntent(rargs));assert.equal(readFileSync(side,'utf8'),'partial ambiguous evidence');rmSync(side);
 sql(ledger,"CREATE TRIGGER deny_insert BEFORE INSERT ON consumed BEGIN SELECT RAISE(ABORT,'injected'); END;");
 denied(recordCooperativeTestRepairIntent(rargs));assert.equal(inspectLedger().length,0);
 sql(ledger,'DROP TRIGGER deny_insert');
 assert.equal(reconcileTestRepairSuccessorCustody({...custodyArgs,expectedHeadDigest:genesisHead.digest,now:q.now}).status,'test-only-dispatched-intent-outcome-unknown');denied(recordCooperativeTestRepairIntent(rargs));
 // Actual issuer consumption survives ambiguous failed local insert and lower rollback.
 assert.equal(readTestIndependentIssuer({...issuerArgs,expectedDigest:issuerDispatchDigest,now:q.now}).dispatch.digest,issuerDispatchDigest);
 writeFileSync(custodyPath,initialCustody);
 denied(recordCooperativeTestRepairIntent(rargs));denied(recordCooperativeTestRepairIntent({...rargs,expectedIssuerDigest:issuerDispatchDigest}));assert.equal(inspectLedger().length,0);
 // Deliberate isolated all-old-trust negative control, never actual recovery.
 writeFileSync(issuerPath,initialIssuer);
 // Canonical journal altered after signature: no durable admission.
 const originalJ=readFileSync(f.journal);writeFileSync(f.journal,JSON.stringify({...JSON.parse(originalJ),id:h('tamper repair')}));
 denied(recordCooperativeTestRepairIntent(rargs));assert.equal(inspectLedger().length,0);writeFileSync(f.journal,originalJ);
 // Two independent processes with public contexts and exact wires race for
 // the same fully revalidated stage. No repair is performed by either.
 const serial=JSON.parse(JSON.stringify(rargs));
 const encodeKey=k=>k.export({type:'spki',format:'der'}).toString('base64');
 const encScope=x=>({...x,current:{...x.current,ed:encodeKey(x.current.ed),pq:encodeKey(x.current.pq)}});
 for(const role of ['payerContext','witnessScope','anchorScope','externalScope','repairScope','replayPinScope','successorAckScope','issuerScope'])serial[role]=encScope(rargs[role]);
 serial.review={...serial.review,supervisorScope:encScope(rargs.review.supervisorScope),reviewerScope:encScope(rargs.review.reviewerScope),
  supervisorWire:Buffer.from(rargs.review.supervisorWire).toString('base64'),reviewerWire:Buffer.from(rargs.review.reviewerWire).toString('base64')};
 for(const field of ['receiptWire','witnessWire','anchorWire','externalWire','repairWire','replayPinWire'])serial[field]=Buffer.from(rargs[field]).toString('base64');
 for(const field of ['dispatchIntent','dispatchCheckpoint'])serial[field]={...rargs[field],wire:Buffer.from(rargs[field].wire).toString('base64')};
 const wrapperURL=new URL('./cooperative-transition-fixture.mjs',import.meta.url).href;
 const childCode=`import {readFileSync} from 'node:fs';import {createPublicKey} from 'node:crypto';import {DatabaseSync} from 'node:sqlite';import {recordCooperativeTestRepairIntent} from ${JSON.stringify(wrapperURL)};
 const a=JSON.parse(readFileSync(0,'utf8'));const dec=k=>createPublicKey({key:Buffer.from(k,'base64'),type:'spki',format:'der'});
 const scope=s=>({...s,current:{...s.current,ed:dec(s.current.ed),pq:dec(s.current.pq)}});
 for(const k of ['payerContext','witnessScope','anchorScope','externalScope','repairScope','replayPinScope','successorAckScope','issuerScope'])a[k]=scope(a[k]);
 for(const k of ['supervisorScope','reviewerScope'])a.review[k]=scope(a.review[k]);
 for(const k of ['supervisorWire','reviewerWire'])a.review[k]=Buffer.from(a.review[k],'base64');
 for(const k of ['receiptWire','witnessWire','anchorWire','externalWire','repairWire','replayPinWire'])a[k]=Buffer.from(a[k],'base64');
 for(const k of ['dispatchIntent','dispatchCheckpoint'])a[k].wire=Buffer.from(a[k].wire,'base64');
 if(process.env.TEST_CRASH_AFTER_ISSUER==='1'){const original=DatabaseSync.prototype.prepare;DatabaseSync.prototype.prepare=function(sql,...rest){if(sql.startsWith('INSERT INTO dispatches'))process.kill(process.pid,'SIGKILL');return original.call(this,sql,...rest);};}
 const result=recordCooperativeTestRepairIntent(a);
 if(process.env.TEST_CRASH_AFTER_COMMIT==='1'&&result.status==='test-repair-intent-recorded-only')process.kill(process.pid,'SIGKILL');
 console.log(JSON.stringify(result));`;
 const attempt=(crash=false,issuerCrash=false)=>new Promise((resolve,reject)=>{
  const c=spawn(process.execPath,['--input-type=module','-e',childCode],{stdio:['pipe','pipe','pipe'],env:{...process.env,TEST_CRASH_AFTER_COMMIT:crash?'1':'0',TEST_CRASH_AFTER_ISSUER:issuerCrash?'1':'0'}});let out='',err='';
  const timer=setTimeout(()=>{c.kill('SIGKILL');reject(Error('fixture child timeout'));},15000);
  c.stdout.on('data',x=>out+=x);c.stderr.on('data',x=>err+=x);c.on('error',reject);
  c.on('close',(code,signal)=>{clearTimeout(timer);try{if(crash||issuerCrash){assert.equal(signal,'SIGKILL');assert.equal(out,'');resolve({status:'killed-before-reply'});}else{assert.equal(code,0,err);resolve(JSON.parse(out));}}catch(e){reject(e);}});
  c.stdin.end(JSON.stringify(serial));
 });
 // Kill the actual named recorder at the first custody INSERT, after the
 // issuer's durable marker, while neither lower store has mutated.
 const preIssuerCrashLedger=readFileSync(ledger);
 assert.deepEqual(await attempt(false,true),{status:'killed-before-reply'});
 assert.deepEqual(readFileSync(ledger),preIssuerCrashLedger);assert.deepEqual(readFileSync(custodyPath),initialCustody);
 assert.equal(readTestIndependentIssuer({...issuerArgs,expectedDigest:issuerDispatchDigest,now:q.now}).dispatch.digest,issuerDispatchDigest);
 denied(recordCooperativeTestRepairIntent(rargs));denied(recordCooperativeTestRepairIntent({...rargs,expectedIssuerDigest:issuerDispatchDigest}));
 // Explicit restore all old trusted fixture state to exercise independent race.
 writeFileSync(issuerPath,initialIssuer);
 const races=await Promise.all([attempt(),attempt()]);
 assert.deepEqual(races.map(x=>x.status).sort(),['blocked','test-repair-intent-recorded-only']);assert.equal(races.find(x=>x.status==='test-repair-intent-recorded-only').issuerDispatchDigest,issuerDispatchDigest);
 let records=inspectLedger();assert.equal(records.length,1);assert.equal(records[0].stage_key,stageKey);assert.equal(records[0].review_digest,i.digest);
 assert.equal(records[0].challenge,repairChallenge);assert.equal(records[0].repair_wire,Buffer.from(repairWire).toString('base64'));
 assert.equal(records[0].consumed_at,q.now);
 const snapshot=inspectTestRepairAdmission(snapshotArgs);
 assert.equal(snapshot.count,1);assert.equal(snapshot.clock,q.now);assert.notEqual(snapshot.digest,initialSnapshot.digest);
 const retainedLedger=readFileSync(ledger);
 const pinArgs={...snapshotArgs,pinScope,challenge:h('separate replay witness challenge'),observedAt:q.now+1,expiresAt:q.now+20,now:q.now+1};
 const pinWire=wire(testRepairReplaySnapshotIntent({...pinArgs,snapshot}),pinKeys);
 const attested={...pinArgs,wire:pinWire};
 assert.deepEqual(verifyTestRepairReplaySnapshot(attested),{status:'independently-attested-replay-snapshot-only',digest:snapshot.digest,count:1});
 denied(verifyTestRepairReplaySnapshot({...attested,now:q.now+2}));denied(verifyTestRepairReplaySnapshot({...attested,challenge:h('wrong')}));
 denied(verifyTestRepairReplaySnapshot({...attested,pinScope:repairScope}));
 assert.deepEqual(readFileSync(ledger),retainedLedger);
 // Stored historical signatures cannot be silently accepted as fresh
 // permission. Detect mutation of either signed wire, exact binding, clock.
 for(const statement of ["UPDATE consumed SET repair_wire='YQ=='","UPDATE consumed SET binding='[]'","UPDATE consumed SET external_wire_hash='"+h('foreign')+"'","UPDATE settings SET clock=clock+1","UPDATE settings SET version=2","DELETE FROM consumed","UPDATE consumed SET pin_wire='YQ=='","UPDATE consumed SET ordinal=2","UPDATE consumed SET pin_challenge='"+h("foreign pin")+"'"]){
  sql(ledger,statement);
  denied(inspectTestRepairAdmission(snapshotArgs));denied(verifyTestRepairReplaySnapshot(attested));
  writeFileSync(ledger,retainedLedger);
 }
 // The external attestation is retained as an exact canonical wire too;
 // a changed wire with a matching recomputed hash still cannot verify.
 const replacedBinding=JSON.parse(records[0].binding);replacedBinding[4]=Buffer.from('foreign external').toString('base64');
 const edit=new DatabaseSync(ledger);try{edit.prepare('UPDATE consumed SET binding=?,external_wire_hash=?').run(JSON.stringify(replacedBinding),h('foreign external'));}finally{edit.close();}
 denied(inspectTestRepairAdmission(snapshotArgs));denied(verifyTestRepairReplaySnapshot(attested));writeFileSync(ledger,retainedLedger);
 // Restore a valid older ledger into the SAME inode: local verification
 // alone cannot distinguish rollback. A separately retained signed snapshot
 // rejects it. This is read-only evidence, not an integrated admission pin.
 writeFileSync(ledger,initialLedger);
 assert.deepEqual(inspectTestRepairAdmission(snapshotArgs),initialSnapshot);
 denied(inspectTestRepairAdmission({...snapshotArgs,expectedDigest:snapshot.digest}));
 denied(verifyTestRepairReplaySnapshot(attested));
 // Latest independently retained pin is required inside the admission
 // transaction, at exact current time and with its own challenge.
 const latestChallenge=h('latest retained predecessor'),latestWire=wire(testRepairReplaySnapshotIntent({
   snapshot,pinScope,challenge:latestChallenge,observedAt:q.now,expiresAt:replayPinExpiresAt}),pinKeys);
 denied(recordCooperativeTestRepairIntent({...rargs,replayPinChallenge:latestChallenge,replayPinWire:latestWire}));
 denied(recordCooperativeTestRepairIntent({...rargs,replayPinWire:undefined}));
 // Explicit negative trust-boundary control: replay the ENTIRE old independently
 // trusted snapshot, clock/challenge and old ledger; a local recorder cannot
 // distinguish their restoration. Kill child AFTER commit before any reply;
 // reopening finds exact consumed evidence. No actual repair is performed.
 denied(recordCooperativeTestRepairIntent(rargs)); // retained dispatch denies local-only rollback
 writeFileSync(custodyPath,initialCustody);
 denied(recordCooperativeTestRepairIntent(rargs));denied(recordCooperativeTestRepairIntent({...rargs,expectedIssuerDigest:issuerDispatchDigest}));
 assert.deepEqual(inspectTestRepairAdmission(snapshotArgs),initialSnapshot);
 writeFileSync(issuerPath,initialIssuer); // deliberate ALL-old-trust negative control in fixture only
 assert.deepEqual(await attempt(true),{status:'killed-before-reply'});
 assert.deepEqual(inspectTestRepairAdmission(snapshotArgs),snapshot);
 denied(recordCooperativeTestRepairIntent(rargs));
 assert.deepEqual(verifyTestRepairReplaySnapshot(attested),{status:'independently-attested-replay-snapshot-only',digest:snapshot.digest,count:1});
 const pending=reconcileTestRepairSuccessorCustody({...custodyArgs,expectedHeadDigest:genesisHead.digest,now:q.now+1});
 assert.equal(pending.status,'test-only-awaiting-successor-acknowledgement');
 const ackArgs={...custodyArgs,transition:pending.transition,head:genesisHead,expectedHeadDigest:genesisHead.digest,challenge:h('acknowledge exact repair successor'),observedAt:q.now+1,expiresAt:q.now+20,now:q.now+1};
 const ackWire=wire(testRepairSuccessorAckIntent(ackArgs),ackKeys),ackHead=expectedTestRepairSuccessorHead({...ackArgs,wire:ackWire});
 const progress={challenge:h('independent retained actual successor'),observedAt:q.now+1,expiresAt:q.now+10,progressFloor:'successor-retained'};
 const progressWire=wire(testRepairPreAckCheckpointIntent({...progress,intent:dispatchIntent,issuerScope,expectedHeadDigest:genesisHead.digest}),issuerKeys);
 const advanced=retainTestIndependentIssuerCheckpoint({...issuerArgs,expectedDigest:issuerDispatchDigest,now:q.now+1,checkpoint:{...progress,wire:progressWire}});
 assert.equal(advanced.count,4);
 const issuerPin={issuerPath,issuerInitialHeadDigest:genesisHead.digest,expectedIssuerDigest:advanced.digest,issuerChallenge:progress.challenge};
 assert.deepEqual(recordTestRepairSuccessorWithIndependentIssuer({...ackArgs,wire:ackWire,...issuerPin}),{status:'test-only-successor-acknowledged',head:ackHead});
 assert.deepEqual(reconcileTestRepairAcknowledgedIssuerHandoff({...custodyArgs,...issuerPin,expectedHeadDigest:ackHead.digest,now:q.now+1}),{status:'test-only-independent-issuer-acknowledged-handoff',head:ackHead,issuerDigest:advanced.digest});
 writeFileSync(ledger,initialLedger);
 denied(recordCooperativeTestRepairIntent({...rargs,expectedSuccessorHeadDigest:ackHead.digest}));
 denied(recordCooperativeTestRepairIntent(rargs)); // stale trusted head conflicts with retained companion
 writeFileSync(ledger,retainedLedger);
 assert.equal(reconcileTestRepairSuccessorCustody({...custodyArgs,expectedHeadDigest:ackHead.digest,now:q.now+1}).status,'test-only-successor-acknowledged');

 // New process or freshly signed nonce cannot consume the same stage twice.
 denied(recordCooperativeTestRepairIntent(rargs));assert.deepEqual(await attempt(),{status:'blocked'});
 const fresh={...repair,repairChallenge:h('fresh but same stage')};
 denied(recordCooperativeTestRepairIntent({...rargs,repairChallenge:fresh.repairChallenge,repairWire:wire(testRepairAdmissionIntent(fresh),K)}));
 // Reissuing both review attestations with different exact digests and
 // fresh independent challenges still cannot consume the same physical stage.
 const review2={...review,expiresAt:299},i2=stoppedWriterReviewIntents(review2),signed2={...review2,supervisorWire:wire(i2.supervisor,S),reviewerWire:wire(i2.reviewer,R)};
 const ext2={...ext,reviewDigest:i2.digest,challenge:h('refreshed external challenge')},externalWire2=wire(externalPinReviewIntent(ext2),E);
 const refreshed={...rargs,review:signed2,externalChallenge:ext2.challenge,externalWire:externalWire2,repairChallenge:h('refreshed repair challenge')};
 const intent2={...repair,reviewDigest:i2.digest,externalChallenge:ext2.challenge,externalWire:externalWire2,repairChallenge:refreshed.repairChallenge};
 assert.notEqual(i2.digest,i.digest);
 assert.equal(reviewExternallyAttestedCooperativeStage(refreshed).status,'externally-attested-stage-review-only');
 denied(recordCooperativeTestRepairIntent({...refreshed,repairWire:wire(testRepairAdmissionIntent(intent2),K)}));
 assert.deepEqual(inspectLedger(),records);assert.deepEqual(reviewExternallyAttestedCooperativeStage(rargs),result);
 denied(recoverCooperativeTransition(q));assert.ok(existsSync(lock));assert.deepEqual(watched.map(path=>readFileSync(path)),before);
});

test('read-only review writer guard holds every SQLite writer slot across separate process and preserves sidecars',t=>{
 const f=fixture(t),paths=[f.outboxPath,f.witnessPath,f.anchorPath],before=paths.map(p=>readFileSync(p));
 const result=withCooperativeFixtureLease(f.outboxPath,()=>withReviewWriterExclusion(paths,()=>{
  const code="import {DatabaseSync} from 'node:sqlite'; for(const p of process.argv.slice(1)){const d=new DatabaseSync(p);try{d.exec('PRAGMA busy_timeout=0; BEGIN IMMEDIATE');process.exit(3);}catch(e){if(!/locked|busy/i.test(e.message))process.exit(4);}finally{d.close();}}";
  const child=spawnSync(process.execPath,['--input-type=module','-e',code,...paths],{encoding:'utf8',timeout:10000});
  assert.equal(child.error,undefined);assert.equal(child.status,0,child.stderr);
  // Plain readers work and protected rows remain unchanged.
  assert.deepEqual(paths.map(p=>readFileSync(p)),before);assert.equal(rows(f.outboxPath).length,0);
  return {status:'checked'};
 }));
 assert.deepEqual(result,{status:'checked'});
 for(const p of paths){const db=new DatabaseSync(p);try{db.exec('BEGIN IMMEDIATE; ROLLBACK');}finally{db.close();}}
 // Unknown sidecar evidence must remain untouched, not trigger SQLite recovery.
 for(const p of paths)for(const suffix of ['-journal','-wal','-shm']){
  const side=p+suffix;writeFileSync(side,'untrusted partial sidecar');
  denied(withReviewWriterExclusion(paths,()=>{throw Error('Must not enter');}));
  assert.equal(readFileSync(side,'utf8'),'untrusted partial sidecar');rmSync(side);
 }
 assert.deepEqual(paths.map(p=>readFileSync(p)),before);
 denied(withReviewWriterExclusion([paths[0],paths[0],paths[2]],()=>({status:'unexpected'})));
});

test('external retained-pin observation is bound to exact time, challenge and successor',()=>{
 const E=keys(),external=scope('external-test',E);
 const x={reviewDigest:h('review evidence'),retainedPin:{sequence:7,actionHash:h('prior'),snapshotDigest:h('old')},
 targetPin:{sequence:8,actionHash:h('next'),snapshotDigest:h('snapshot')},roles:['prior','target'],
 challenge:h('fresh verifier challenge'),scope:external,observedAt:202,expiresAt:203,now:202};
 const sign=wire(externalPinReviewIntent(x),E),a={...x,wire:sign};
 assert.equal(verifyExternalPinReview(a),true);
 assert.equal(verifyExternalPinReview({...a,now:203}),false);
 assert.equal(verifyExternalPinReview({...a,reviewDigest:h('replacement evidence')}),false);
 assert.equal(verifyExternalPinReview({...a,challenge:h('another request')}),false);
 assert.equal(verifyExternalPinReview({...a,retainedPin:{...x.retainedPin,snapshotDigest:h('replaced pin')}}),false);
 assert.throws(()=>externalPinReviewIntent({...x,targetPin:{...x.targetPin,sequence:9}}));
});

test('test repair intent binds actual stage, exact external wire and independent challenge, with bounded time',()=>{
 const K=keys(),repairScope=scope('seventh-test',K);
 const x={stageKey:h('stage'),reviewDigest:h('review'),retainedPin:{sequence:3,actionHash:h('prior'),snapshotDigest:h('old')},targetPin:{sequence:4,actionHash:h('target'),snapshotDigest:h('next')},
 roles:['prior','target'],externalWire:Buffer.from('inert external wire'),externalChallenge:h('ext'),externalExpiresAt:250,repairChallenge:h('independent'),scope:repairScope,observedAt:202,expiresAt:220};
 const original=testRepairAdmissionIntent(x);
 for(const y of [{...x,stageKey:h('other')},{...x,externalWire:Buffer.from('different')},{...x,roles:['target','prior']},{...x,repairChallenge:h('new')},{...x,observedAt:203},{...x,reviewDigest:h('changed')}])
  assert.notEqual(testRepairAdmissionIntent(y).actionHash,original.actionHash);
 for(const y of [{...x,repairChallenge:x.externalChallenge},{...x,expiresAt:x.observedAt},{...x,expiresAt:x.externalExpiresAt+1},{...x,targetPin:{...x.targetPin,sequence:6}}])
  assert.throws(()=>testRepairAdmissionIntent(y));
});

test('isolated replay recorder CAS rejects concurrent same snapshot on distinct inert stage preimages',async t=>{
 // This deliberately exercises only the internal fixture ledger boundary,
 // not the full wrapper or a valid stopped stage. No actual repair exists.
 const f=fixture(t),paths=[f.outboxPath,f.witnessPath,f.anchorPath],before=paths.map(p=>readFileSync(p));
 const K=keys(),E=keys(),R=keys(),repair=scope('inert recorder repair',K),external=scope('inert recorder external',E),pinScope=scope('inert recorder retained snapshot',R);
 const A=keys(),ackScope=scope('inert recorder successor acknowledgement',A),custodyPath=paths[0]+'.test-successor-custody.sqlite';
 const I=keys(),issuerScope=scope('inert dispatch issuer fixture',I);const a={paths,scope:repair,externalScope:external,pinScope,ackScope,custodyPath,issuerScope};
 initializeTestRepairAdmission({...a,cap:3});
 const init=initializeTestRepairSuccessorCustody(a);assert.equal(init.status,'test-only-successor-acknowledged');a.expectedHeadDigest=init.head.digest;
 const initial=inspectTestRepairAdmission(a),now=200,pinExpiresAt=250;
 function signedPin(snapshot,pinChallenge){
  return {pinChallenge,pinObservedAt:now,pinExpiresAt,pinWire:wire(testRepairReplaySnapshotIntent({snapshot,pinScope,challenge:pinChallenge,observedAt:now,expiresAt:pinExpiresAt}),R)};
 }
 function requestRecord(name,replay){
  const stagedId=h(name+' staged'),retainedPin={sequence:0,actionHash:h(name+' prior'),snapshotDigest:h(name+' prior snapshot')},
   targetPin={sequence:1,actionHash:h(name+' target'),snapshotDigest:h(name+' target snapshot')},roles=['prior','target'],
   reviewDigest=h(name+' inert review'),externalChallenge=h(name+' external challenge'),externalExpiresAt=250,repairChallenge=h(name+' separate repair challenge'),expiresAt=240;
  const externalWire=wire(externalPinReviewIntent({reviewDigest,retainedPin,targetPin,roles,challenge:externalChallenge,scope:external,observedAt:now,expiresAt:externalExpiresAt}),E);
  const req={...a,stagedId,stageKey:testRepairStageKey({paths,stagedId,targetPin}),retainedPin,targetPin,roles,reviewDigest,externalChallenge,externalExpiresAt,externalWire,repairChallenge,expiresAt,observedAt:now,now,...replay};
  return authorize({...req,wire:wire(testRepairAdmissionIntent(req),K)},init.head);
 }
 function authorize(req,head){const p=expectedTestRepairAdmissionTransition({...req,predecessor:inspectTestRepairAdmission(a)});if(p.status!=='test-only-prospective-admission-transition'||p.transition.predecessor.digest!==head.snapshot.digest)return req;const pre={transition:p.transition,head,challenge:h(req.stageKey+head.digest+' dispatch'),observedAt:now,expiresAt:now+10};const dispatchIntent={...pre,wire:wire(testRepairPreAckIntent({...pre,issuerScope}),I)};const cp={challenge:h(req.stageKey+head.digest+' checkpoint'),observedAt:now,expiresAt:now+5};return {...req,dispatchIntent,dispatchCheckpoint:{...cp,wire:wire(testRepairPreAckCheckpointIntent({...cp,intent:dispatchIntent,issuerScope,expectedHeadDigest:head.digest,progressFloor:'intent-retained'}),I)}};}
 const shared=signedPin(initial,h('distinct stages same retained pin')),req=[requestRecord('A',shared),requestRecord('B',shared)];
 const key=k=>k.export({type:'spki',format:'der'}).toString('base64');
 const serScope=x=>({...x,current:{...x.current,ed:key(x.current.ed),pq:key(x.current.pq)}});
 const url=new URL('./test-repair-admission.mjs',import.meta.url).href;
 const childCode=`import {readFileSync} from 'node:fs';import {createPublicKey} from 'node:crypto';import {recordTestRepairIntentAfterReview} from ${JSON.stringify(url)};
 const a=JSON.parse(readFileSync(0,'utf8'));const key=x=>createPublicKey({key:Buffer.from(x,'base64'),type:'spki',format:'der'});
 for(const n of ['scope','externalScope','pinScope','ackScope','issuerScope'])a[n].current={...a[n].current,ed:key(a[n].current.ed),pq:key(a[n].current.pq)};
 for(const k of ['wire','externalWire','pinWire'])a[k]=Buffer.from(a[k],'base64');
 for(const k of ['dispatchIntent','dispatchCheckpoint'])a[k].wire=Buffer.from(a[k].wire,'base64');
 console.log(JSON.stringify(recordTestRepairIntentAfterReview(a)));`;
 function run(r){return new Promise((resolve,reject)=>{
  const x={...r};for(const n of ['scope','externalScope','pinScope','ackScope','issuerScope'])x[n]=serScope(x[n]);for(const k of ['wire','externalWire','pinWire'])x[k]=Buffer.from(x[k]).toString('base64');for(const k of ['dispatchIntent','dispatchCheckpoint'])x[k]={...x[k],wire:Buffer.from(x[k].wire).toString('base64')};
  const child=spawn(process.execPath,['--input-type=module','-e',childCode],{stdio:['pipe','pipe','pipe']});let out='',err='';
  const timer=setTimeout(()=>{child.kill('SIGKILL');reject(Error('fixture child timeout'));},15000);
  child.stdout.on('data',s=>out+=s);child.stderr.on('data',s=>err+=s);child.on('error',reject);
  child.on('close',code=>{clearTimeout(timer);try{assert.equal(code,0,err);resolve(JSON.parse(out));}catch(e){reject(e);}});
  child.stdin.end(JSON.stringify(x));
 });}
 const outcomes=await Promise.all(req.map(run));assert.deepEqual(outcomes.map(x=>x.status).sort(),['blocked','test-repair-intent-recorded-only']);
 const latest=inspectTestRepairAdmission(a);assert.equal(latest.count,1);assert.notEqual(latest.digest,initial.digest);
 const loser=req[outcomes.findIndex(x=>x.status==='blocked')];
 denied(recordTestRepairIntentAfterReview(loser)); // distinct stage with valid but stale pin
 denied(recordTestRepairIntentAfterReview({...loser,...signedPin(latest,shared.pinChallenge)})); // pin challenge reuse
 let fresh={...loser,...signedPin(latest,h('fresh successor pin'))};
 denied(recordTestRepairIntentAfterReview(fresh)); // predecessor valid but custody pending
 const pending=reconcileTestRepairSuccessorCustody({...a,now});assert.equal(pending.status,'test-only-awaiting-successor-acknowledgement');
 const ack={...a,head:pending.head,transition:pending.transition,challenge:h('distinct stage acknowledgement'),observedAt:now,expiresAt:now+20,now};
 const ackWire=wire(testRepairSuccessorAckIntent(ack),A),next=expectedTestRepairSuccessorHead({...ack,wire:ackWire});
 assert.deepEqual(recordTestRepairSuccessorAcknowledgement({...ack,wire:ackWire}),{status:'test-only-successor-acknowledged',head:next});
 denied(recordTestRepairIntentAfterReview(fresh)); // stale custody head
 fresh=authorize({...fresh,expectedHeadDigest:next.digest},next);
 denied(recordTestRepairIntentAfterReview({...fresh,...signedPin(latest,shared.pinChallenge)})); // reused pin challenge still blocked
 assert.deepEqual(recordTestRepairIntentAfterReview(fresh),{status:'test-repair-intent-recorded-only'});
 const successor=inspectTestRepairAdmission(a);assert.equal(successor.count,2);assert.notEqual(successor.digest,latest.digest);
 denied(recordTestRepairIntentAfterReview(fresh));
 const ledger=paths[0]+'.test-repair-admission.sqlite',bytes=readFileSync(ledger);
 sql(ledger,'UPDATE consumed SET ordinal=3 WHERE ordinal=2');
 denied(inspectTestRepairAdmission(a));writeFileSync(ledger,bytes);
 assert.deepEqual(inspectTestRepairAdmission(a),successor);
 assert.deepEqual(paths.map(p=>readFileSync(p)),before);
});
