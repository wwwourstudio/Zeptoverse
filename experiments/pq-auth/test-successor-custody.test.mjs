import {test} from 'node:test';import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';import {mkdtempSync,mkdirSync,rmSync,writeFileSync,readFileSync,existsSync,realpathSync,symlinkSync} from 'node:fs';import {tmpdir} from 'node:os';import {join} from 'node:path';import {spawn,spawnSync} from 'node:child_process';import {DatabaseSync} from 'node:sqlite';
import {issueEpoch,encodeEpochWire} from './epoch-receipt.mjs';import {externalPinReviewIntent} from './external-pin-review.mjs';
import {initializeTestRepairAdmission,inspectTestRepairAdmission,testRepairStageKey,testRepairAdmissionIntent,testRepairReplaySnapshotIntent,recordTestRepairIntentAfterReview,withTestRepairAdmissionTransitionForCustody,expectedTestRepairAdmissionTransition} from './test-repair-admission.mjs';
import {initializeTestRepairSuccessorCustody,reconcileTestRepairSuccessorCustody,recordTestRepairSuccessorAcknowledgement,testRepairSuccessorAckIntent,expectedTestRepairSuccessorHead,testRepairPreAckIntent,testRepairPreAckCheckpointIntent,reconcileTestRepairPreAckWitness} from './test-successor-custody.mjs';
const h=x=>createHash('sha256').update(x).digest('hex'),keys=()=>({ed:generateKeyPairSync('ed25519'),pq:generateKeyPairSync('ml-dsa-65')});
const scope=(n,k)=>({deployment:h('isolated fixture'),audience:h(n+' audience'),policyHash:h(n+' policy'),current:{principal:h(n),keyEpoch:0,ed:k.ed.publicKey,pq:k.pq.publicKey}});
const wire=(i,k)=>encodeEpochWire(issueEpoch(i,k.ed.privateKey,k.pq.privateKey));const blocked=r=>assert.deepEqual(r,{status:'blocked'});
function fixture(t){const dir=mkdtempSync(join(realpathSync(tmpdir()),'zepto-test-successor-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));const paths=['a','b','c'].map(n=>join(dir,n));paths.forEach((p,i)=>writeFileSync(p,'inert protected '+i));const original=paths.map(p=>readFileSync(p));const custDir=join(dir,'independent');mkdirSync(custDir);const custodyPath=join(custDir,'witness.test-successor-custody.sqlite');
 const K=keys(),E=keys(),P=keys(),A=keys(),W=keys();const a={paths,scope:scope('repair',K),externalScope:scope('review',E),pinScope:scope('predecessor',P),ackScope:scope('successor',A),issuerScope:scope('external issuer fixture',W),custodyPath};
 initializeTestRepairAdmission({...a,cap:5});const init=initializeTestRepairSuccessorCustody(a);assert.equal(init.status,'test-only-successor-acknowledged');const head=init.head;let currentHead=head;const local=paths[0]+'.test-repair-admission.sqlite';const originalLocal=readFileSync(local),originalCustody=readFileSync(custodyPath);
 function request(n,now){const snapshot=inspectTestRepairAdmission(a),stagedId=h(n+' stage'),retainedPin={sequence:0,actionHash:h(n+' prior'),snapshotDigest:h(n+' prior snapshot')},targetPin={sequence:1,actionHash:h(n+' next'),snapshotDigest:h(n+' next snapshot')},roles=['prior','target'],reviewDigest=h(n+' inert review'),externalChallenge=h(n+' external'),repairChallenge=h(n+' repair'),pinChallenge=h(n+' pin'),externalExpiresAt=now+45,expiresAt=now+30,pinExpiresAt=now+40;
  const externalWire=wire(externalPinReviewIntent({reviewDigest,retainedPin,targetPin,roles,challenge:externalChallenge,scope:a.externalScope,observedAt:now,expiresAt:externalExpiresAt}),E),pinWire=wire(testRepairReplaySnapshotIntent({snapshot,challenge:pinChallenge,pinScope:a.pinScope,observedAt:now,expiresAt:pinExpiresAt}),P);
  const q={...a,expectedHeadDigest:currentHead.digest,stagedId,stageKey:testRepairStageKey({paths,stagedId,targetPin}),retainedPin,targetPin,roles,reviewDigest,externalChallenge,externalExpiresAt,externalWire,repairChallenge,expiresAt,observedAt:now,now,pinChallenge,pinObservedAt:now,pinExpiresAt,pinWire};return authorize({...q,wire:wire(testRepairAdmissionIntent(q),K)},currentHead);}
 function authorize(q,head){const prospective=expectedTestRepairAdmissionTransition({...q,predecessor:inspectTestRepairAdmission(a)});if(prospective.status!=='test-only-prospective-admission-transition'||prospective.transition.predecessor.digest!==head.snapshot.digest)return q;const base={transition:prospective.transition,head,challenge:h(q.stageKey+' dispatch '+head.digest),observedAt:q.now,expiresAt:q.now+15};const intent={...base,wire:wire(testRepairPreAckIntent({...base,issuerScope:a.issuerScope}),W)};const c={challenge:h(q.stageKey+' checkpoint '+head.digest),observedAt:q.now,expiresAt:q.now+10};return {...q,expectedHeadDigest:head.digest,dispatchIntent:intent,dispatchCheckpoint:{...c,wire:wire(testRepairPreAckCheckpointIntent({...c,intent,issuerScope:a.issuerScope,expectedHeadDigest:head.digest,progressFloor:'intent-retained'}),W)}};}
 function append(n,now,headOverride){let q=request(n,now);if(headOverride)q=authorize(q,headOverride);
 assert.deepEqual(recordTestRepairIntentAfterReview(q),{status:'test-repair-intent-recorded-only'});return inspectTestRepairAdmission(a);}
 function retain(h){currentHead=h;}
 const reconcile=(head,now)=>reconcileTestRepairSuccessorCustody({...a,expectedHeadDigest:head.digest,now});
 function ack(pending,now,challenge=h('ack '+now)){const i={transition:pending.transition,head:pending.head,challenge,ackScope:a.ackScope,observedAt:now,expiresAt:now+20};const w=wire(testRepairSuccessorAckIntent(i),A),next=expectedTestRepairSuccessorHead({...i,wire:w});return {next,args:{...a,expectedHeadDigest:pending.head.digest,challenge,observedAt:now,expiresAt:now+20,now,wire:w},intent:i};}
 const intact=()=>assert.deepEqual(paths.map(p=>readFileSync(p)),original);
 return {a,head,local,custodyPath,originalLocal,originalCustody,append,request,reconcile,ack,intact,retain,authorize,W};}
function child(args,crash=false){const key=k=>k.export({type:'spki',format:'der'}).toString('base64'),x={...args,wire:Buffer.from(args.wire).toString('base64')};for(const n of ['scope','externalScope','pinScope','ackScope','issuerScope'])x[n]={...x[n],current:{...x[n].current,ed:key(x[n].current.ed),pq:key(x[n].current.pq)}};const url=new URL('./test-successor-custody.mjs',import.meta.url).href;
 const code=`import {readFileSync} from 'node:fs';import {createPublicKey} from 'node:crypto';import {recordTestRepairSuccessorAcknowledgement as record} from ${JSON.stringify(url)};const a=JSON.parse(readFileSync(0,'utf8')),key=x=>createPublicKey({key:Buffer.from(x,'base64'),type:'spki',format:'der'});for(const n of ['scope','externalScope','pinScope','ackScope','issuerScope'])a[n].current={...a[n].current,ed:key(a[n].current.ed),pq:key(a[n].current.pq)};a.wire=Buffer.from(a.wire,'base64');const r=record(a);if(${crash}&&r.status==='test-only-successor-acknowledged')process.kill(process.pid,'SIGKILL');console.log(JSON.stringify(r));`;
 return {code,input:JSON.stringify(x)};}

test('independent custody genesis, exact successor signature, monotonic time and no authority',t=>{const f=fixture(t);assert.equal(f.reconcile(f.head,100).status,'test-only-successor-acknowledged');blocked(initializeTestRepairSuccessorCustody(f.a));blocked(reconcileTestRepairSuccessorCustody({...f.a,now:100}));blocked(reconcileTestRepairSuccessorCustody({...f.a,expectedHeadDigest:f.head.digest,ackScope:f.a.pinScope,now:100}));
 f.append('first',200);blocked(f.reconcile(f.head,199));const pending=f.reconcile(f.head,201);assert.equal(pending.status,'test-only-awaiting-successor-acknowledgement');assert.equal(pending.transition.predecessor.count,0);assert.equal(pending.transition.successor.count,1);
 const ack=f.ack(pending,202),fork=f.ack({...pending,transition:{...pending.transition,successor:{...pending.transition.successor,digest:h('signed wrong successor')}}},202),wrongTerminal=f.ack({...pending,transition:{...pending.transition,entry:{...pending.transition.entry,actionHash:h('signed wrong terminal')}}},202);blocked(recordTestRepairSuccessorAcknowledgement(fork.args));blocked(recordTestRepairSuccessorAcknowledgement(wrongTerminal.args));for(const bad of [{...ack.args,now:201},{...ack.args,challenge:h('wrong')},{...ack.args,expiresAt:222+1},{...ack.args,wire:Buffer.from('bad')},{...ack.args,expectedHeadDigest:h('wrong head')},{...ack.args,ackScope:f.a.pinScope}])blocked(recordTestRepairSuccessorAcknowledgement(bad));
 assert.equal(f.reconcile(f.head,202).status,'test-only-awaiting-successor-acknowledgement');blocked(f.reconcile(ack.next,202));assert.deepEqual(recordTestRepairSuccessorAcknowledgement(ack.args),{status:'test-only-successor-acknowledged',head:ack.next});blocked(recordTestRepairSuccessorAcknowledgement(ack.args));blocked(f.reconcile(f.head,202));blocked(f.reconcile(ack.next,201));assert.equal(f.reconcile(ack.next,202).status,'test-only-successor-acknowledged');
 f.retain(ack.next);f.append('second',210);const p2=f.reconcile(ack.next,211),a2=f.ack(p2,212,ack.intent.challenge);blocked(recordTestRepairSuccessorAcknowledgement(a2.args));const a3=f.ack(p2,213);assert.equal(recordTestRepairSuccessorAcknowledgement(a3.args).status,'test-only-successor-acknowledged');f.intact();});

test('actual process death after acknowledgement commit before reply reconciles only with retained proposed head',t=>{const f=fixture(t);f.append('crash',200);const p=f.reconcile(f.head,201),a=f.ack(p,202),x=child(a.args,true);const c=spawnSync(process.execPath,['--input-type=module','-e',x.code],{input:x.input,encoding:'utf8',timeout:15000});assert.equal(c.error,undefined);assert.equal(c.signal,'SIGKILL');assert.equal(c.stdout,'');blocked(f.reconcile(f.head,203));assert.deepEqual(f.reconcile(a.next,203),{status:'test-only-successor-acknowledged',head:a.next});blocked(recordTestRepairSuccessorAcknowledgement(a.args));f.intact();});

test('retained latest custody head rejects local rollback, fork, custody restore; coordinated stale trust limitation',t=>{const f=fixture(t);f.append('one',200);const p=f.reconcile(f.head,201),a=f.ack(p,202);assert.equal(recordTestRepairSuccessorAcknowledgement(a.args).status,'test-only-successor-acknowledged');const local=readFileSync(f.local),custody=readFileSync(f.custodyPath);
 writeFileSync(f.local,f.originalLocal);blocked(f.reconcile(a.next,203));blocked(recordTestRepairIntentAfterReview({...f.request('alternate',204),expectedHeadDigest:a.next.digest}));blocked(recordTestRepairIntentAfterReview(f.request('alternate',204)));writeFileSync(f.local,local);
 writeFileSync(f.custodyPath,f.originalCustody);blocked(f.reconcile(a.next,205));blocked(f.reconcile(f.head,205));
 // Known trust limit: restoring both exact local stores AND independently trusted old head/time
 // cannot be detected by the local fixture. This is NOT production external custody.
 writeFileSync(f.local,f.originalLocal);assert.deepEqual(f.reconcile(f.head,199),{status:'test-only-successor-acknowledged',head:f.head});blocked(f.reconcile(a.next,205));
 // Deliberately trust the entire old external context in the isolated test.
 // A valid alternate inert append demonstrates coordinated rollback limitation.
 f.append('alternate under trusted old context',199,f.head);
 writeFileSync(f.custodyPath,custody);blocked(f.reconcile(a.next,205));
 blocked(recordTestRepairIntentAfterReview({...f.request('fork-next',205),expectedHeadDigest:a.next.digest}));
 blocked(recordTestRepairIntentAfterReview(f.request('fork-next',205)));
 writeFileSync(f.local,local);assert.equal(f.reconcile(a.next,205).status,'test-only-successor-acknowledged');f.intact();});

test('multi-step disagreement, altered signed history, unknown sidecars and alias close fail-closed',t=>{const f=fixture(t);f.append('first',200);const a=f.ack(f.reconcile(f.head,201),202);assert.equal(recordTestRepairSuccessorAcknowledgement(a.args).status,'test-only-successor-acknowledged');const bytes=readFileSync(f.custodyPath);for(const sql of ["UPDATE acknowledgements SET wire='YQ=='",'UPDATE acknowledgements SET observed_at=201',"UPDATE acknowledgements SET head_digest='"+h('altered')+"'",'DELETE FROM acknowledgements','UPDATE settings SET version=0',"UPDATE dispatches SET binding='[]'",'DELETE FROM dispatches']){const db=new DatabaseSync(f.custodyPath);db.exec(sql);db.close();blocked(f.reconcile(a.next,203));writeFileSync(f.custodyPath,bytes);}writeFileSync(f.custodyPath+'-wal','foreign sidecar');blocked(f.reconcile(a.next,203));rmSync(f.custodyPath+'-wal');const alias=join(join(f.custodyPath,'..'),'alias.test-successor-custody.sqlite');symlinkSync(f.custodyPath,alias);blocked(reconcileTestRepairSuccessorCustody({...f.a,custodyPath:alias,expectedHeadDigest:a.next.digest,now:203}));f.retain(a.next);f.append('two',210);blocked(recordTestRepairIntentAfterReview(f.request('three',211)));assert.equal(f.reconcile(a.next,212).status,'test-only-awaiting-successor-acknowledgement');f.intact();});

test('two independent acknowledgement processes CAS one exact successor',async t=>{const f=fixture(t);f.append('race',200);const p=f.reconcile(f.head,201),a=f.ack(p,202,h('race A')),b=f.ack(p,202,h('race B'));
 const launch=x=>new Promise((resolve,reject)=>{const v=child(x);const c=spawn(process.execPath,['--input-type=module','-e',v.code],{stdio:['pipe','pipe','pipe']});let out='',err='';const timer=setTimeout(()=>{c.kill('SIGKILL');reject(Error('child timeout'));},15000);c.stdout.on('data',s=>out+=s);c.stderr.on('data',s=>err+=s);c.on('error',reject);c.on('close',code=>{clearTimeout(timer);try{assert.equal(code,0,err);resolve(JSON.parse(out));}catch(e){reject(e);}});c.stdin.end(v.input);});const results=await Promise.all([launch(a.args),launch(b.args)]);assert.deepEqual(results.map(x=>x.status).sort(),['blocked','test-only-successor-acknowledged']);const winner=[a,b][results.findIndex(x=>x.status==='test-only-successor-acknowledged')];assert.equal(f.reconcile(winner.next,203).status,'test-only-successor-acknowledged');blocked(f.reconcile(f.head,203));f.intact();});

test('read-locked actual predecessor/terminal observation excludes concurrent admission commit',t=>{const f=fixture(t);f.append('first',200);const snapshot=inspectTestRepairAdmission(f.a),later=f.request('second',210);const result=withTestRepairAdmissionTransitionForCustody(f.a,obs=>{assert.deepEqual(obs.snapshot,snapshot);blocked(recordTestRepairIntentAfterReview(later));return {status:'test-checked-read-only'};});assert.deepEqual(result,{status:'test-checked-read-only'});assert.deepEqual(inspectTestRepairAdmission(f.a),snapshot);f.intact();});

test('companion writer in independent process blocks local commit; pending successor cannot be bypassed by fresh pin',async t=>{
 const f=fixture(t),first=f.request('first',200),localBefore=readFileSync(f.local),custodyBefore=readFileSync(f.custodyPath);
 // Real independent SQLite writer slot, not a mocked guard.
 const code=`import {DatabaseSync} from 'node:sqlite';const d=new DatabaseSync(process.argv[1]);d.exec('PRAGMA busy_timeout=0; BEGIN IMMEDIATE');console.log('ready');process.stdin.resume();process.stdin.on('data',()=>{d.exec('ROLLBACK');d.close();process.exit(0);});`;
 const c=spawn(process.execPath,['--input-type=module','-e',code,f.custodyPath],{stdio:['pipe','pipe','pipe']});let out='',err='';
 await new Promise((resolve,reject)=>{const timer=setTimeout(()=>{c.kill('SIGKILL');reject(Error('custody writer timeout'));},10000);
  c.stdout.on('data',x=>{out+=x;if(out.includes('ready')){clearTimeout(timer);resolve();}});c.stderr.on('data',x=>err+=x);c.on('error',reject);c.on('close',x=>{if(!out.includes('ready')){clearTimeout(timer);reject(Error(err||String(x)));}});});
 try{blocked(recordTestRepairIntentAfterReview(first));assert.deepEqual(readFileSync(f.local),localBefore);}
 finally{const done=new Promise((resolve,reject)=>{c.on('close',code=>{try{assert.equal(code,0,err);resolve();}catch(e){reject(e);}});});c.stdin.end('release');await done;}
 assert.deepEqual(readFileSync(f.custodyPath),custodyBefore);
 assert.deepEqual(recordTestRepairIntentAfterReview(first),{status:'test-repair-intent-recorded-only'});
 assert.notDeepEqual(readFileSync(f.custodyPath),custodyBefore); // dispatch recorded, no auto ack
 const pending=f.reconcile(f.head,201),a=f.ack(pending,202);
 const second=f.request('second',203);
 blocked(recordTestRepairIntentAfterReview(second)); // fresh predecessor pin; old custody pending
 blocked(recordTestRepairIntentAfterReview({...second,expectedHeadDigest:a.next.digest})); // prospective is not durable ack
 assert.equal(f.reconcile(f.head,203).status,'test-only-awaiting-successor-acknowledgement');
 assert.deepEqual(recordTestRepairSuccessorAcknowledgement(a.args),{status:'test-only-successor-acknowledged',head:a.next});
 blocked(recordTestRepairIntentAfterReview(second)); // stale expected acknowledged head
 assert.deepEqual(recordTestRepairIntentAfterReview(f.authorize({...second,expectedHeadDigest:a.next.digest},a.next)),{status:'test-repair-intent-recorded-only'});
 assert.equal(f.reconcile(a.next,204).status,'test-only-awaiting-successor-acknowledgement');
 f.intact();
});

test('independently retained prospective intent distinguishes pre-ack exact commit, ambiguity, rollback and acknowledgement',t=>{
 const f=fixture(t),W=f.W,issuerScope=f.a.issuerScope;
 const req=f.request('pre-ack crash',200),predecessor=inspectTestRepairAdmission(f.a);
 const prospective=expectedTestRepairAdmissionTransition({...req,predecessor});
 assert.equal(prospective.status,'test-only-prospective-admission-transition');
 blocked(expectedTestRepairAdmissionTransition({...req,predecessor:{...predecessor,digest:h('foreign predecessor')}}));
 blocked(expectedTestRepairAdmissionTransition({...req,predecessor,wire:Buffer.from('mismatch')}));
 const transition=prospective.transition,base={transition,head:f.head,challenge:h('independently retained before dispatch'),observedAt:200,expiresAt:220};
 const intent={...base,wire:wire(testRepairPreAckIntent({...base,issuerScope}),W)};
 const a={...f.a,issuerScope,intent};
 function checkpoint(progressFloor,head,now,challenge=h('fresh issuer challenge '+now+' '+progressFloor)){
  const c={...a,progressFloor,expectedHeadDigest:head.digest,challenge,observedAt:now,expiresAt:now+20,now};
  return {...c,wire:wire(testRepairPreAckCheckpointIntent(c),W)};
 }
 const before=checkpoint('intent-retained',f.head,201),oldLocal=readFileSync(f.local),oldCustody=readFileSync(f.custodyPath);
 assert.deepEqual(reconcileTestRepairPreAckWitness(before),{status:'test-only-retained-intent-outcome-unknown',head:f.head});
 blocked(reconcileTestRepairPreAckWitness({...before,now:202}));blocked(reconcileTestRepairPreAckWitness({...before,challenge:h('wrong')}));
 blocked(reconcileTestRepairPreAckWitness({...before,issuerScope:f.a.ackScope}));
 blocked(reconcileTestRepairPreAckWitness({...before,progressFloor:'successor-retained'}));
 blocked(reconcileTestRepairPreAckWitness({...before,intent:{...intent,transition:{...transition,successor:{...transition.successor,digest:h('tamper')}}}}));
 assert.deepEqual(readFileSync(f.local),oldLocal);assert.deepEqual(readFileSync(f.custodyPath),oldCustody);
 // Actual full lower-level inert recorder process commits, then is killed
 // before sending any response. The signed prospective intent was retained first.
 const key=k=>k.export({type:'spki',format:'der'}).toString('base64'),ser={...req};
 for(const n of ['scope','externalScope','pinScope','ackScope','issuerScope'])ser[n]={...ser[n],current:{...ser[n].current,ed:key(ser[n].current.ed),pq:key(ser[n].current.pq)}};
 for(const n of ['wire','externalWire','pinWire'])ser[n]=Buffer.from(ser[n]).toString('base64');
 ser.dispatchIntent={...ser.dispatchIntent,wire:Buffer.from(ser.dispatchIntent.wire).toString('base64')};ser.dispatchCheckpoint={...ser.dispatchCheckpoint,wire:Buffer.from(ser.dispatchCheckpoint.wire).toString('base64')};
 const url=new URL('./test-repair-admission.mjs',import.meta.url).href;
 const code=`import {readFileSync} from 'node:fs';import {createPublicKey} from 'node:crypto';import {recordTestRepairIntentAfterReview} from ${JSON.stringify(url)};
 const a=JSON.parse(readFileSync(0,'utf8'));const key=x=>createPublicKey({type:'spki',format:'der',key:Buffer.from(x,'base64')});
 for(const n of ['scope','externalScope','pinScope','ackScope','issuerScope'])a[n].current={...a[n].current,ed:key(a[n].current.ed),pq:key(a[n].current.pq)};
 for(const n of ['wire','externalWire','pinWire'])a[n]=Buffer.from(a[n],'base64');a.dispatchIntent.wire=Buffer.from(a.dispatchIntent.wire,'base64');a.dispatchCheckpoint.wire=Buffer.from(a.dispatchCheckpoint.wire,'base64');
 const result=recordTestRepairIntentAfterReview(a);if(result.status==='test-repair-intent-recorded-only')process.kill(process.pid,'SIGKILL');console.log(JSON.stringify(result));`;
 const killed=spawnSync(process.execPath,['--input-type=module','-e',code],{input:JSON.stringify(ser),encoding:'utf8',timeout:15000});
 assert.equal(killed.error,undefined);assert.equal(killed.signal,'SIGKILL');assert.equal(killed.stdout,'');
 const postCommit=readFileSync(f.local),dispatchedCustody=readFileSync(f.custodyPath),pending=f.reconcile(f.head,201);
 assert.equal(pending.status,'test-only-awaiting-successor-acknowledgement');assert.deepEqual(pending.transition,transition);
 // Verify historical intent even after its original validity window; the
 // separately signed current checkpoint must use genuinely trusted fresh time.
 const known=checkpoint('successor-retained',f.head,230);
 assert.deepEqual(reconcileTestRepairPreAckWitness(known),{status:'test-only-retained-intent-committed-awaiting-acknowledgement',head:f.head,transition});
 assert.deepEqual(readFileSync(f.local),postCommit);assert.deepEqual(readFileSync(f.custodyPath),dispatchedCustody);
 blocked(reconcileTestRepairPreAckWitness(checkpoint('acknowledged',f.head,230)));
 // Rollback before ack is not proof of nonexecution: if issuer has retained
 // the observed successor, fail closed instead of authorizing re-dispatch.
 writeFileSync(f.local,oldLocal);blocked(reconcileTestRepairPreAckWitness(known));
 assert.deepEqual(reconcileTestRepairPreAckWitness(checkpoint('intent-retained',f.head,231)),{status:'test-only-retained-intent-outcome-unknown',head:f.head});
 // A different exact, otherwise valid inert stage under the old local
 // predecessor is a fork relative to the independently retained intent.
 const alternate=f.request('fork after local pre-ack rollback',231);
 blocked(recordTestRepairIntentAfterReview(alternate));blocked(recordTestRepairIntentAfterReview(req));
 blocked(reconcileTestRepairPreAckWitness(checkpoint('successor-retained',f.head,232)));
 writeFileSync(f.local,postCommit);
 // Only explicit independently signed acknowledgement changes companion.
 const ack=f.ack(f.reconcile(f.head,232),233);
 blocked(reconcileTestRepairPreAckWitness(checkpoint('acknowledged',ack.next,233)));
 assert.deepEqual(recordTestRepairSuccessorAcknowledgement(ack.args),{status:'test-only-successor-acknowledged',head:ack.next});
 const final=checkpoint('acknowledged',ack.next,234);
 assert.deepEqual(reconcileTestRepairPreAckWitness(final),{status:'test-only-retained-intent-acknowledged',head:ack.next,transition});
 const custodyCommitted=readFileSync(f.custodyPath);blocked(reconcileTestRepairPreAckWitness(known));
 writeFileSync(f.custodyPath,oldCustody);blocked(reconcileTestRepairPreAckWitness(final));writeFileSync(f.custodyPath,custodyCommitted);
 assert.deepEqual(reconcileTestRepairPreAckWitness(final),{status:'test-only-retained-intent-acknowledged',head:ack.next,transition});f.intact();
});

test('mandatory signed exact pre-dispatch witness, durable pending intent and no retry after failed local write',t=>{
 const f=fixture(t),req=f.request('retained first',200),local=readFileSync(f.local),custody=readFileSync(f.custodyPath);
 for(const bad of [{...req,dispatchIntent:undefined},{...req,dispatchCheckpoint:undefined},{...req,issuerScope:f.a.ackScope},{...req,dispatchIntent:{...req.dispatchIntent,challenge:h('other')}},{...req,dispatchCheckpoint:{...req.dispatchCheckpoint,observedAt:201}},{...req,dispatchCheckpoint:{...req.dispatchCheckpoint,wire:Buffer.from('bad')}}])blocked(recordTestRepairIntentAfterReview(bad));
 assert.deepEqual(readFileSync(f.local),local);assert.deepEqual(readFileSync(f.custodyPath),custody);
 const db=new DatabaseSync(f.local);db.exec("CREATE TRIGGER fail_dispatch_local BEFORE INSERT ON consumed BEGIN SELECT RAISE(ABORT,'inert failure'); END");db.close();
 blocked(recordTestRepairIntentAfterReview(req));const db2=new DatabaseSync(f.local);db2.exec('DROP TRIGGER fail_dispatch_local');db2.close();
 assert.equal(inspectTestRepairAdmission(f.a).count,0);assert.notDeepEqual(readFileSync(f.custodyPath),custody);
 assert.equal(f.reconcile(f.head,201).status,'test-only-dispatched-intent-outcome-unknown');blocked(recordTestRepairIntentAfterReview(req));blocked(recordTestRepairIntentAfterReview(f.request('different stage',201)));
 assert.equal(inspectTestRepairAdmission(f.a).count,0);f.intact();
});

test('actual kill after durable dispatch reservation before inert local append leaves unknown and blocks all retry',t=>{
 const f=fixture(t),req=f.request('crash before local append',200),old=readFileSync(f.local),prior=inspectTestRepairAdmission(f.a),key=k=>k.export({type:'spki',format:'der'}).toString('base64');
 const x={...req,snapshot:prior,local:f.local};for(const n of ['scope','externalScope','pinScope','ackScope','issuerScope'])x[n]={...x[n],current:{...x[n].current,ed:key(x[n].current.ed),pq:key(x[n].current.pq)}};
 for(const n of ['wire','externalWire','pinWire'])x[n]=Buffer.from(x[n]).toString('base64');for(const n of ['dispatchIntent','dispatchCheckpoint'])x[n]={...x[n],wire:Buffer.from(x[n].wire).toString('base64')};
 const url=new URL('./test-successor-custody.mjs',import.meta.url).href;
 const code=`import {readFileSync} from 'node:fs';import {createPublicKey} from 'node:crypto';import {DatabaseSync} from 'node:sqlite';import {withAlignedTestRepairSuccessorGuard} from ${JSON.stringify(url)};
 const a=JSON.parse(readFileSync(0,'utf8')),key=x=>createPublicKey({key:Buffer.from(x,'base64'),type:'spki',format:'der'});
 for(const n of ['scope','externalScope','pinScope','ackScope','issuerScope'])a[n].current={...a[n].current,ed:key(a[n].current.ed),pq:key(a[n].current.pq)};
 for(const n of ['wire','externalWire','pinWire'])a[n]=Buffer.from(a[n],'base64');for(const n of ['dispatchIntent','dispatchCheckpoint'])a[n].wire=Buffer.from(a[n].wire,'base64');
 const db=new DatabaseSync(a.local);db.exec('BEGIN IMMEDIATE');
 // Test lower guard boundary only: no local record SQL or external action.
 const r=withAlignedTestRepairSuccessorGuard(a,a.snapshot,a.dispatchIntent.transition,()=>process.kill(process.pid,'SIGKILL'));console.log(JSON.stringify(r));db.exec('ROLLBACK');db.close();`;
 const c=spawnSync(process.execPath,['--input-type=module','-e',code],{input:JSON.stringify(x),encoding:'utf8',timeout:15000});assert.equal(c.error,undefined);assert.equal(c.signal,'SIGKILL');assert.equal(c.stdout,'');
 assert.deepEqual(readFileSync(f.local),old);assert.deepEqual(inspectTestRepairAdmission(f.a),prior);
 assert.equal(f.reconcile(f.head,201).status,'test-only-dispatched-intent-outcome-unknown');blocked(recordTestRepairIntentAfterReview(req));blocked(recordTestRepairIntentAfterReview(f.request('fork after killed dispatch',201)));assert.equal(inspectTestRepairAdmission(f.a).count,0);f.intact();
});

import {initializeTestIndependentIssuer,retainTestIndependentIssuerIntent,retainTestIndependentIssuerCheckpoint,readTestIndependentIssuer,expectedTestIndependentIssuerDispatchDigest} from './test-independent-issuer.mjs';
function independentIssuerFixture(f){
 const dir=join(f.custodyPath,'..','..','issuer-domain');mkdirSync(dir);
 const a={issuerPath:join(dir,'retained.test-independent-issuer.sqlite'),issuerScope:f.a.issuerScope,initialHeadDigest:f.head.digest};
 const init=initializeTestIndependentIssuer(a);assert.equal(init.status,'test-only-independent-issuer-retained');return {a,init};
}
function retainedCheckpoint(f,i,now,progressFloor='intent-retained',challenge=h('issuer durable checkpoint '+now)){
 const c={progressFloor,challenge,observedAt:now,expiresAt:now+10};
 return {...c,wire:wire(testRepairPreAckCheckpointIntent({...c,intent:i,issuerScope:f.a.issuerScope,expectedHeadDigest:i.head.digest}),f.W)};
}
test('separate issuer retains exact signed intent before delivery, monotonic checkpoint and no reissue',t=>{
 const f=fixture(t),{a,init}=independentIssuerFixture(f),empty=readFileSync(a.issuerPath),q=f.request('issuer original',200),fork=f.request('issuer fork',200),i=q.dispatchIntent;
 const local=readFileSync(f.local),custody=readFileSync(f.custodyPath);
 assert.equal(init.count,0);blocked(initializeTestIndependentIssuer(a));
 blocked(retainTestIndependentIssuerIntent({...a,expectedDigest:init.digest,now:201,intent:i}));
 const first=retainTestIndependentIssuerIntent({...a,expectedDigest:init.digest,now:200,intent:i});assert.equal(first.count,1);
 assert.equal(first.intent.wire,Buffer.from(i.wire).toString('base64'));blocked(retainTestIndependentIssuerIntent({...a,expectedDigest:init.digest,now:200,intent:fork.dispatchIntent}));blocked(retainTestIndependentIssuerIntent({...a,expectedDigest:first.digest,now:200,intent:fork.dispatchIntent}));blocked(readTestIndependentIssuer({...a,expectedDigest:init.digest,now:200}));
 const c={...q.dispatchCheckpoint,progressFloor:'intent-retained'};
 const pending=retainTestIndependentIssuerCheckpoint({...a,expectedDigest:first.digest,now:200,checkpoint:c});assert.equal(pending.count,2);
 assert.equal(pending.checkpoint.wire,Buffer.from(c.wire).toString('base64'));
 blocked(retainTestIndependentIssuerCheckpoint({...a,expectedDigest:pending.digest,now:200,checkpoint:c}));
 blocked(retainTestIndependentIssuerCheckpoint({...a,expectedDigest:pending.digest,now:200,checkpoint:{...c,wire:fork.dispatchCheckpoint.wire}}));
 assert.deepEqual(readTestIndependentIssuer({...a,expectedDigest:pending.digest,now:201,requireFresh:true,challenge:c.challenge}),pending);
 blocked(readTestIndependentIssuer({...a,expectedDigest:pending.digest,now:211,requireFresh:true,challenge:c.challenge}));
 // Existing guarded recorder still needs independent local/companion evidence; this store never dispatches.
 assert.deepEqual(readFileSync(f.local),local);assert.deepEqual(readFileSync(f.custodyPath),custody);
 assert.deepEqual(recordTestRepairIntentAfterReview(q),{status:'test-repair-intent-recorded-only'});
 const later=retainedCheckpoint(f,i,220,'successor-retained'),advanced=retainTestIndependentIssuerCheckpoint({...a,expectedDigest:pending.digest,now:220,checkpoint:later});assert.equal(advanced.count,3);
 const stale=retainedCheckpoint(f,i,221,'intent-retained');
 blocked(retainTestIndependentIssuerCheckpoint({...a,expectedDigest:advanced.digest,now:221,checkpoint:stale}));
 blocked(retainTestIndependentIssuerCheckpoint({...a,expectedDigest:advanced.digest,now:219,checkpoint:later}));
 blocked(readTestIndependentIssuer({...a,expectedDigest:pending.digest,now:220}));
 assert.deepEqual(readTestIndependentIssuer({...a,expectedDigest:advanced.digest,now:400}),advanced);
 const bytes=readFileSync(a.issuerPath);
 for(const sql of ["UPDATE journal SET binding='{}' WHERE ordinal=1","DELETE FROM journal WHERE ordinal=3","UPDATE journal SET observed_at=201 WHERE ordinal=2"]){const db=new DatabaseSync(a.issuerPath);db.exec(sql);db.close();blocked(readTestIndependentIssuer({...a,expectedDigest:advanced.digest,now:400}));writeFileSync(a.issuerPath,bytes);}
 // Independent caller retains latest digest, detects even valid old DB restoration.
 writeFileSync(a.issuerPath,empty);blocked(readTestIndependentIssuer({...a,expectedDigest:advanced.digest,now:400}));
 // Entire old trusting context remains an explicit negative control; no production antirollback guarantee.
 assert.deepEqual(readTestIndependentIssuer({...a,expectedDigest:init.digest,now:199}),init);
 writeFileSync(a.issuerPath,bytes);f.intact();
});
test('issuer SIGKILL after retention commit before reply, same/fork retry fail closed',t=>{
 const f=fixture(t),{a,init}=independentIssuerFixture(f),q=f.request('issuer lost reply',200),fork=f.request('issuer competitor',200),i=q.dispatchIntent;
 const key=k=>k.export({type:'spki',format:'der'}).toString('base64'),input=JSON.stringify({...a,expectedDigest:init.digest,now:200,intent:{...i,wire:Buffer.from(i.wire).toString('base64')},issuerScope:{...a.issuerScope,current:{...a.issuerScope.current,ed:key(a.issuerScope.current.ed),pq:key(a.issuerScope.current.pq)}}});
 const url=new URL('./test-independent-issuer.mjs',import.meta.url).href;
 const code=`import {readFileSync} from 'node:fs';import {createPublicKey} from 'node:crypto';import {retainTestIndependentIssuerIntent as retain} from ${JSON.stringify(url)};const a=JSON.parse(readFileSync(0,'utf8')),key=x=>createPublicKey({key:Buffer.from(x,'base64'),type:'spki',format:'der'});a.issuerScope.current.ed=key(a.issuerScope.current.ed);a.issuerScope.current.pq=key(a.issuerScope.current.pq);a.intent.wire=Buffer.from(a.intent.wire,'base64');const r=retain(a);if(r.status==='test-only-independent-issuer-retained')process.kill(process.pid,'SIGKILL');console.log(JSON.stringify(r));`;
 const child=spawnSync(process.execPath,['--input-type=module','-e',code],{input,encoding:'utf8',timeout:15000});
 assert.equal(child.error,undefined);assert.equal(child.signal,'SIGKILL');assert.equal(child.stdout,'');
 for(const intent of [i,fork.dispatchIntent])blocked(retainTestIndependentIssuerIntent({...a,expectedDigest:init.digest,now:200,intent}));
 blocked(readTestIndependentIssuer({...a,expectedDigest:init.digest,now:200}));
 // Independently reconstruct prospective journal pin from the preimage retained before child dispatch.
 const hashJSON=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
 const digest=hashJSON(['zeptoverse.test-independent-issuer-retention.v1','step',init.digest,'intent',1,JSON.stringify({...i,wire:Buffer.from(i.wire).toString('base64')})]);
 const recovered=readTestIndependentIssuer({...a,expectedDigest:digest,now:201});assert.equal(recovered.count,1);assert.equal(recovered.intent.wire,Buffer.from(i.wire).toString('base64'));
 blocked(retainTestIndependentIssuerIntent({...a,expectedDigest:digest,now:200,intent:fork.dispatchIntent}));f.intact();
});

import {recordTestRepairIntentWithIndependentIssuer,recordTestRepairSuccessorWithIndependentIssuer,reconcileTestRepairAcknowledgedIssuerHandoff} from './test-successor-custody.mjs';
test('explicit retained-issuer inert dispatch and actual acknowledged successor handoff fail closed',t=>{
 const f=fixture(t),{a,init}=independentIssuerFixture(f),q=f.request('strict retained original',200),fork=f.request('strict retained fork',200);
 const empty=readFileSync(a.issuerPath),local=readFileSync(f.local),custody=readFileSync(f.custodyPath);
 const pin=(args,digest,challenge)=>({...args,issuerPath:a.issuerPath,issuerInitialHeadDigest:a.initialHeadDigest,expectedIssuerDigest:digest,issuerChallenge:challenge});
 blocked(recordTestRepairIntentWithIndependentIssuer(q));
 blocked(recordTestRepairIntentWithIndependentIssuer(pin(q,init.digest,q.dispatchCheckpoint.challenge)));
 const i=retainTestIndependentIssuerIntent({...a,expectedDigest:init.digest,now:200,intent:q.dispatchIntent});
 const c=retainTestIndependentIssuerCheckpoint({...a,expectedDigest:i.digest,now:200,checkpoint:{...q.dispatchCheckpoint,progressFloor:'intent-retained'}});
 const strict=pin(q,c.digest,q.dispatchCheckpoint.challenge);
 blocked(recordTestRepairIntentWithIndependentIssuer(pin(fork,c.digest,q.dispatchCheckpoint.challenge)));
 blocked(recordTestRepairIntentWithIndependentIssuer({...strict,expectedIssuerDigest:i.digest}));
 blocked(recordTestRepairIntentWithIndependentIssuer({...strict,issuerChallenge:h('wrong checkpoint')}));
 const lock=new DatabaseSync(a.issuerPath);lock.exec('BEGIN IMMEDIATE');blocked(recordTestRepairIntentWithIndependentIssuer(strict));lock.exec('ROLLBACK');lock.close();
 assert.deepEqual(readFileSync(f.local),local);assert.deepEqual(readFileSync(f.custodyPath),custody);
 const retained=readFileSync(a.issuerPath);writeFileSync(a.issuerPath,empty);blocked(recordTestRepairIntentWithIndependentIssuer(strict));writeFileSync(a.issuerPath,retained);
 const dispatchDigest=expectedTestIndependentIssuerDispatchDigest({expectedDigest:c.digest,count:c.count,intent:q.dispatchIntent,checkpoint:{...q.dispatchCheckpoint,progressFloor:'intent-retained'},now:200});
 assert.deepEqual(recordTestRepairIntentWithIndependentIssuer(strict),{status:'test-repair-intent-recorded-only',issuerDispatchDigest:dispatchDigest});
 blocked(recordTestRepairIntentWithIndependentIssuer(strict));
 const consumed=readTestIndependentIssuer({...a,expectedDigest:dispatchDigest,now:200});assert.equal(consumed.count,3);assert.equal(consumed.dispatch.digest,dispatchDigest);
 assert.equal(consumed.checkpoint.progressFloor,'intent-retained');
 // Both lower stores rolled back while the consumed issuer remains retained.
 const localCommitted=readFileSync(f.local),custodyCommitted=readFileSync(f.custodyPath),issuerCommitted=readFileSync(a.issuerPath);
 writeFileSync(f.local,local);writeFileSync(f.custodyPath,custody);
 blocked(recordTestRepairIntentWithIndependentIssuer(strict));
 blocked(recordTestRepairIntentWithIndependentIssuer(pin(q,dispatchDigest,q.dispatchCheckpoint.challenge)));
 assert.deepEqual(readFileSync(f.local),local);assert.deepEqual(readFileSync(f.custodyPath),custody);assert.deepEqual(readFileSync(a.issuerPath),issuerCommitted);
 const refreshedCP=retainedCheckpoint(f,q.dispatchIntent,200,'intent-retained',h('fresh but already consumed issuer checkpoint'));
 const refreshed=retainTestIndependentIssuerCheckpoint({...a,expectedDigest:dispatchDigest,now:200,checkpoint:refreshedCP});
 assert.equal(refreshed.count,4);assert.equal(refreshed.dispatch.digest,dispatchDigest);
 const {progressFloor:unused,...refreshedDispatch}=refreshedCP;
 blocked(recordTestRepairIntentWithIndependentIssuer(pin({...q,dispatchCheckpoint:refreshedDispatch},refreshed.digest,refreshedCP.challenge)));
 assert.deepEqual(readFileSync(f.local),local);assert.deepEqual(readFileSync(f.custodyPath),custody);
 writeFileSync(f.local,localCommitted);writeFileSync(f.custodyPath,custodyCommitted);
 // Historical marker tamper or schema downgrade cannot pass retained digest.
 const refreshedBytes=readFileSync(a.issuerPath);
 for(const statement of ["UPDATE journal SET binding='{}' WHERE kind='dispatch'","DELETE FROM journal WHERE kind='dispatch'","UPDATE settings SET version=1"]){
  const edit=new DatabaseSync(a.issuerPath);edit.exec(statement);edit.close();blocked(readTestIndependentIssuer({...a,expectedDigest:refreshed.digest,now:200}));writeFileSync(a.issuerPath,refreshedBytes);
 }
 const pending=f.reconcile(f.head,201),ack=f.ack(pending,202);
 blocked(recordTestRepairSuccessorWithIndependentIssuer(pin(ack.args,c.digest,q.dispatchCheckpoint.challenge)));
 const cp=retainedCheckpoint(f,q.dispatchIntent,202,'successor-retained'),next=retainTestIndependentIssuerCheckpoint({...a,expectedDigest:refreshed.digest,now:202,checkpoint:cp});
 const strictAck=pin(ack.args,next.digest,cp.challenge),handoff=pin({...f.a,expectedHeadDigest:ack.next.digest,now:202},next.digest,cp.challenge);
 // A different valid issuer-journal history of the SAME intent but a distinct
 // dispatch checkpoint must not acknowledge this actual companion dispatch.
 const alt={...a,issuerPath:join(a.issuerPath,'..','other.test-independent-issuer.sqlite')};
 const altG=initializeTestIndependentIssuer(alt);
 const altI=retainTestIndependentIssuerIntent({...alt,expectedDigest:altG.digest,now:200,intent:q.dispatchIntent});
 const altCP=retainedCheckpoint(f,q.dispatchIntent,200,'intent-retained',h('different signed initial checkpoint'));
 const altC=retainTestIndependentIssuerCheckpoint({...alt,expectedDigest:altI.digest,now:200,checkpoint:altCP});
 // Deliberately restore lower fixture bytes to construct a separate valid
 // consumed issuer history, NOT retry in the retained original issuer.
 writeFileSync(f.local,local);writeFileSync(f.custodyPath,custody);
 const {progressFloor:ignored,...altDispatchCheckpoint}=altCP;
 const altDispatchDigest=expectedTestIndependentIssuerDispatchDigest({expectedDigest:altC.digest,count:altC.count,intent:q.dispatchIntent,checkpoint:altCP,now:200});
 assert.deepEqual(recordTestRepairIntentWithIndependentIssuer({...pin({...q,dispatchCheckpoint:altDispatchCheckpoint},altC.digest,altCP.challenge),issuerPath:alt.issuerPath}),{status:'test-repair-intent-recorded-only',issuerDispatchDigest:altDispatchDigest});
 writeFileSync(f.local,localCommitted);writeFileSync(f.custodyPath,custodyCommitted);
 const altN=retainTestIndependentIssuerCheckpoint({...alt,expectedDigest:altDispatchDigest,now:202,checkpoint:cp});
 assert.equal(altN.count,4);
 blocked(recordTestRepairSuccessorWithIndependentIssuer({...strictAck,issuerPath:alt.issuerPath,expectedIssuerDigest:altN.digest}));

 blocked(reconcileTestRepairAcknowledgedIssuerHandoff(handoff));
 assert.deepEqual(recordTestRepairSuccessorWithIndependentIssuer(strictAck),{status:'test-only-successor-acknowledged',head:ack.next});
 blocked(recordTestRepairSuccessorWithIndependentIssuer(strictAck));
 const bytes=readFileSync(a.issuerPath);
 assert.deepEqual(reconcileTestRepairAcknowledgedIssuerHandoff(handoff),{status:'test-only-independent-issuer-acknowledged-handoff',head:ack.next,issuerDigest:next.digest});
 blocked(reconcileTestRepairAcknowledgedIssuerHandoff({...handoff,expectedHeadDigest:f.head.digest}));
 blocked(reconcileTestRepairAcknowledgedIssuerHandoff({...handoff,now:213}));
 blocked(reconcileTestRepairAcknowledgedIssuerHandoff({...handoff,expectedIssuerDigest:c.digest}));
 writeFileSync(a.issuerPath,retained);blocked(reconcileTestRepairAcknowledgedIssuerHandoff(handoff));writeFileSync(a.issuerPath,bytes);
 assert.deepEqual(readFileSync(a.issuerPath),bytes);f.intact();
});
