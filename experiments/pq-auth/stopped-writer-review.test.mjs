import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,readFileSync,existsSync,renameSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {issueEpoch,encodeEpochWire} from './epoch-receipt.mjs';
import {stoppedWriterReviewIntents,verifyStoppedWriterReview} from './stopped-writer-review.mjs';
import {reviewStoppedFixtureExclusively,withCooperativeFixtureLease} from './cooperative-fixture-lease.mjs';
const h=x=>createHash('sha256').update(x).digest('hex'),keys=()=>({ed:generateKeyPairSync('ed25519'),pq:generateKeyPairSync('ml-dsa-65')});
const S=keys(),R=keys(),F=keys();
const scope=(name,k)=>({deployment:h('fixture'),audience:h(name+' audience'),policyHash:h(name+' policy'),current:{principal:h(name),keyEpoch:0,ed:k.ed.publicKey,pq:k.pq.publicKey}});
const supervisorScope=scope('supervisor',S),reviewerScope=scope('reviewer',R);
const wire=(i,k)=>encodeEpochWire(issueEpoch(i,k.ed.privateKey,k.pq.privateKey));
const denied=x=>assert.deepEqual(x,{status:'blocked'});
function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'zv-stopped-review-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const outboxPath=join(dir,'db'),lock=outboxPath+'.stage.lock',journal=outboxPath+'.transition-journal';
 writeFileSync(outboxPath,'inert');
 // Actual isolated child exclusively creates its lock, writes inert canonical
 // evidence, reports descriptor identity, and is reaped by spawnSync.
 const child=spawnSync(process.execPath,['-e',`
 const fs=require('node:fs');const path=process.argv[1];const fd=fs.openSync(path+'.stage.lock','wx',0o600);const s=fs.fstatSync(fd,{bigint:true});
 fs.writeFileSync(path+'.transition-journal','{"inert":true}',{flag:'wx'});
 fs.writeSync(1,JSON.stringify({pid:process.pid,lockIdentity:{device:String(s.dev),inode:String(s.ino)}}));process.kill(process.pid,'SIGKILL');`,outboxPath],{encoding:'utf8',timeout:5000});
 assert.equal(child.error,undefined);assert.equal(child.signal,'SIGKILL');
 const report=JSON.parse(child.stdout);assert.equal(report.pid,child.pid);
 const writer={fixtureId:h(dir),pid:report.pid,signal:child.signal,lockIdentity:report.lockIdentity};
 const args={outboxPath,writer,supervisorScope,reviewerScope,issuedAt:100,expiresAt:200,now:150};
 const approvals=(a=args)=>{const i=stoppedWriterReviewIntents(a);return {...a,supervisorWire:wire(i.supervisor,S),reviewerWire:wire(i.reviewer,R)};};
 return {args,approvals,lock,journal};
}
test('actual reaped fixture and independent exact hybrid reviews produce review-only record; bytes preserved',t=>{
 const f=fixture(t),q=f.approvals(),r=verifyStoppedWriterReview(q);
 assert.equal(r.status,'authenticated-review-only');assert.equal(r.digest,stoppedWriterReviewIntents(q).digest);
 assert.equal(readFileSync(f.journal,'utf8'),'{"inert":true}');assert.ok(existsSync(f.lock));
 assert.deepEqual(verifyStoppedWriterReview(q),r); // idempotent review, not consumed authority
});
test('wrong signer, swapped roles, expiry, changed writer and aliased authority fail closed',t=>{
 const f=fixture(t),q=f.approvals(),i=stoppedWriterReviewIntents(q);
 denied(verifyStoppedWriterReview({...q,supervisorWire:q.reviewerWire}));
 denied(verifyStoppedWriterReview({...q,reviewerWire:wire({...i.reviewer,keyID:stoppedWriterReviewIntents({...q,reviewerScope:scope('foreign',F)}).reviewer.keyID},F)}));
 denied(verifyStoppedWriterReview({...q,now:200}));
 denied(verifyStoppedWriterReview({...q,writer:{...q.writer,pid:q.writer.pid+1}}));
 denied(verifyStoppedWriterReview({...q,reviewerScope:scope('different role',S)}));
 denied(verifyStoppedWriterReview({...q,supervisorWire:undefined}));
 assert.ok(existsSync(f.lock));
});
test('artifact alteration, same-byte replacement lock, and partial journal never authorize review',t=>{
 const f=fixture(t),q=f.approvals();
 writeFileSync(f.journal,'{"inert":false}');denied(verifyStoppedWriterReview(q));
 writeFileSync(f.journal,'{"inert":');denied(verifyStoppedWriterReview(q));assert.throws(()=>stoppedWriterReviewIntents(q));assert.equal(readFileSync(f.journal,'utf8'),'{"inert":');
 writeFileSync(f.journal,'{"inert":true}');
 renameSync(f.lock,f.lock+'.original');writeFileSync(f.lock,'');
 denied(verifyStoppedWriterReview(q));assert.throws(()=>stoppedWriterReviewIntents(q));
 assert.ok(existsSync(f.lock));assert.ok(existsSync(f.lock+'.original'));
});

test('independent signatures verify inside cooperative OS lease; no repair authority',t=>{
 const f=fixture(t),q=f.approvals();
 assert.deepEqual(reviewStoppedFixtureExclusively(q),{status:'coordinated-review-only',digest:stoppedWriterReviewIntents(q).digest});
 denied(reviewStoppedFixtureExclusively({...q,now:200}));
 assert.deepEqual(withCooperativeFixtureLease(q.outboxPath,()=>{denied(reviewStoppedFixtureExclusively(q));return {status:'checked'};}),{status:'checked'});
 assert.ok(existsSync(f.lock));assert.equal(readFileSync(f.journal,'utf8'),'{"inert":true}');
});
