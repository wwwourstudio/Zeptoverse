// TEST ONLY. Crash-journaled canonical append proposal and dual-approved,
// idempotent partial role advancement. Never executes, transfers or signs.
// Caller supplies independent latest pin, current payer context and explicit
// role approvals; no remote authority or externally fresh clock is supplied here.
import {realpathSync,statSync,lstatSync,openSync,closeSync,unlinkSync,writeFileSync,readSync,fsyncSync,fstatSync,constants} from 'node:fs';
import {dirname} from 'node:path';
import {releaseOwnedStageLock} from './stage-lock.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {issuerID} from './receipt.mjs';
import {openEpochOutbox} from './epoch-outbox.mjs';
import {captureTransitionSnapshot,snapshotDigest,planAppendTransition} from './epoch-transition.mjs';
import {verifyEpochWire} from './epoch-receipt.mjs';
import {transitionApprovalIntents,verifyTransitionApprovals} from './transition-approval.mjs';
import {openVerifiedTransitionHead} from './verified-transition-head.mjs';
import {withCooperativeFixtureLease} from './cooperative-fixture-lease.mjs';
import {verifyStoppedWriterReview} from './stopped-writer-review.mjs';
import {withReviewWriterExclusion} from './review-writer-exclusion.mjs';
import {verifyExternalPinReview} from './external-pin-review.mjs';
import {testRepairStageKey} from './test-repair-admission.mjs';
import {recordTestRepairIntentWithIndependentIssuer} from './test-successor-custody.mjs';

const DOMAIN='zeptoverse.verified-transition-journal.test.v1',GENESIS='0'.repeat(64),CAP=4*1024*1024;
const hex=x=>typeof x==='string'&&x.length===64&&/^[a-f0-9]{64}$/.test(x);
const uint=x=>Number.isSafeInteger(x)&&x>=0;
const exact=(o,k)=>o!==null&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===k.length&&k.every(x=>Object.hasOwn(o,x));
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const validPin=p=>exact(p,['sequence','actionHash','snapshotDigest'])&&uint(p.sequence)&&hex(p.actionHash)&&hex(p.snapshotDigest)&&(p.sequence===0)===(p.actionHash===GENESIS);
const same=(a,b)=>validPin(a)&&validPin(b)&&a.sequence===b.sequence&&a.actionHash===b.actionHash&&a.snapshotDigest===b.snapshotDigest;
const blocked=()=>({status:'blocked'});
const journalKeys=['version','scope','head','prior','receiptWire','payerNow','nextDigest','id','receiptSha256'];
function scopeID(w,a,g){
 const identity=s=>[s.deployment,s.audience,s.policyHash,s.current.principal,s.current.keyEpoch,issuerID(s.current.ed,s.current.pq)];
 return hash([DOMAIN,identity(w),identity(a),g]);
}
function wireCopy(w){
 if(!(w instanceof Uint8Array)||w.byteLength<1||w.byteLength>8192)throw Error('Invalid receipt bytes');
 return Buffer.from(w);
}
function syncDirectory(path){
 const fd=openSync(dirname(path),'r');try{fsyncSync(fd);}finally{closeSync(fd);}
}
function writeJournal(path,journal){
 const data=Buffer.from(JSON.stringify(journal));
 if(data.length>CAP)throw Error('Journal exceeds bound');
 // Exclusive creation. A partial/corrupt journal after a crash blocks instead
 // of being discarded; never silently overwrite an existing candidate.
 const fd=openSync(path,'wx',0o600);
 try{writeFileSync(fd,data);fsyncSync(fd);}finally{closeSync(fd);}
 syncDirectory(path);
}
function readCanonical(path){
 let fd;
 try{fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW);}catch(e){if(e.code==='ENOENT')return null;throw e;}
 try{
  const st=fstatSync(fd);if(!st.isFile()||st.nlink!==1||!uint(st.size)||st.size<1||st.size>CAP)throw Error('Invalid staging journal');
  const data=Buffer.alloc(st.size);let used=0;
  while(used<data.length){const n=readSync(fd,data,used,data.length-used,null);if(!n)throw Error('Truncated staging journal');used+=n;}
  if(readSync(fd,Buffer.alloc(1),0,1,null)!==0)throw Error('Staging journal grew');
  const j=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(data));
  if(j===null||typeof j!=='object'||Array.isArray(j)||!data.equals(Buffer.from(JSON.stringify(j))))throw Error('Invalid canonical data');
  return j;
 }finally{closeSync(fd);}
}
function validJournal(j){
  if(!exact(j,journalKeys)||j.version!==1||!validPin(j.head)||!hex(j.scope)||!uint(j.payerNow)||
     ![j.nextDigest,j.id,j.receiptSha256].every(hex)||typeof j.receiptWire!=='string'||
     j.receiptWire.length>10924)throw Error('Invalid canonical staging journal');
  return j;
}
function readJournal(path){const j=readCanonical(path);return j===null?null:validJournal(j);}
function locked(args,fn){
 if(!args||typeof args!=='object'||Array.isArray(args))return blocked();
 const {outboxPath,witnessPath,anchorPath,witnessScope,anchorScope,genesisDigest,pin,now}=args;
 if(!uint(now)||!validPin(pin)||!hex(genesisDigest)||pin.sequence===Number.MAX_SAFE_INTEGER||
    (pin.sequence===0&&pin.snapshotDigest!==genesisDigest))return blocked();
 let fd,lockPath,w,a,result=blocked();
 try{
  const paths=[outboxPath,witnessPath,anchorPath].map(p=>realpathSync(p));
  const fileID=p=>{const s=statSync(p,{bigint:true});if(!s.isFile())throw Error('Existing regular file required');return s.dev+':'+s.ino;};
  const ids=paths.map(fileID);
  if(new Set(paths).size!==3||new Set(ids).size!==3)return blocked();
  lockPath=paths[0]+'.stage.lock';fd=openSync(lockPath,'wx',0o600);
  w=openVerifiedTransitionHead(paths[1],'witness',witnessScope,anchorScope,genesisDigest);
  a=openVerifiedTransitionHead(paths[2],'anchor',witnessScope,anchorScope,genesisDigest);
  const scope=scopeID(witnessScope,anchorScope,genesisDigest),trustedPin={...pin};
  const ctx={path:paths[0],journalPath:paths[0]+'.transition-journal',scope,head:trustedPin,w,a,filesUnchanged:()=>paths.every((p,i)=>fileID(p)===ids[i])};
  result=fn(ctx);
  if(!ctx.filesUnchanged())result=blocked();
 }catch{result=blocked();}
 finally{
  try{if(a)a.close();}catch{result=blocked();}
  try{if(w)w.close();}catch{result=blocked();}
  if(fd!==undefined&&!releaseOwnedStageLock(lockPath,fd))result=blocked();
 }
 return result;
}
function roleMatches(role,pin,now){
 const s=role.inspect(now);
 return same(s.pin,pin)&&(pin.sequence===0?s.status==='genesis':s.status==='ready');
}
function approvedPrior(ctx,now){return roleMatches(ctx.w,ctx.head,now)&&roleMatches(ctx.a,ctx.head,now);}
function proofFor(j,ctx,wire,payerContext,args){
 if(!j||j.scope!==ctx.scope||j.payerNow!==payerContext?.now||j.receiptWire!==wire.toString('base64')||
    (j.head.sequence===0&&j.head.snapshotDigest!==args.genesisDigest))return null;
 const proof=planAppendTransition({prior:j.prior,trustedPriorDigest:j.head.snapshotDigest,receiptWire:wire,context:payerContext});
 if(!proof||proof.id!==j.id||proof.nextDigest!==j.nextDigest||proof.receiptSha256!==j.receiptSha256)return null;
 return proof;
}
const archivePathFor=ctx=>ctx.journalPath+'.archive-'+ctx.head.sequence+'-'+ctx.head.actionHash;
function decoded(s,cap){
 if(typeof s!=='string'||s.length>Math.ceil(cap/3)*4)throw Error('Invalid encoded evidence');
 const b=Buffer.from(s,'base64');
 if(!b.length||b.length>cap||b.toString('base64')!==s)throw Error('Invalid encoded evidence');
 return b;
}
function archivedPrior(ctx,args){
 if(ctx.head.sequence===0)return true;
 const r=readCanonical(archivePathFor(ctx));
 if(!exact(r,['version','pin','journal','payerContext','issuedAt','expiresAt','witnessWire','anchorWire'])||r.version!==1||!same(r.pin,ctx.head))return false;
 const j=validJournal(r.journal),c=r.payerContext;
 if(!exact(c,['current','expected','now'])||!exact(c.current,['principal','keyEpoch','ed','pq']))return false;
 const k=x=>createPublicKey({key:decoded(x,4096),type:'spki',format:'der'});
 const payerContext={current:{...c.current,ed:k(c.current.ed),pq:k(c.current.pq)},expected:c.expected,now:c.now};
 const wire=decoded(j.receiptWire,8192);
 if(!proofFor(j,ctx,wire,payerContext,args)||!uint(r.issuedAt)||r.issuedAt>args.now)return false;
 const proof=verifyTransitionApprovals({prior:j.prior,receiptWire:wire,nextDigest:j.nextDigest,issuedAt:r.issuedAt,expiresAt:r.expiresAt,witnessWire:decoded(r.witnessWire,8192),anchorWire:decoded(r.anchorWire,8192),now:r.issuedAt,head:j.head,payerContext,witnessScope:args.witnessScope,anchorScope:args.anchorScope});
 return !!proof&&same(ctx.head,{sequence:proof.sequence,actionHash:proof.actionHash,snapshotDigest:proof.snapshotDigest});
}
function proposal(j,wire){return {head:j.head,prior:j.prior,receiptWire:wire,nextDigest:j.nextDigest,id:j.id};}

// Save the canonical inert proposal *before* modifying the outbox. Caller
// may retry exactly the same journal after interruption. If the append never
// happened and the original acceptance clock has passed, fail closed: this
// fixture does not invent a historical authorization timestamp.
export function stageVerifiedTransition(args={}){
 return locked(args,ctx=>{
  const {payerContext,now,witnessScope,anchorScope}=args,wire=wireCopy(args.receiptWire);
  if(!approvedPrior(ctx,now)||!archivedPrior(ctx,args)||!uint(payerContext?.now)||payerContext.now>now)return blocked();
  let journal=readJournal(ctx.journalPath);
  if(journal===null){
   if(payerContext.now!==now||now===Number.MAX_SAFE_INTEGER||!verifyEpochWire(wire,payerContext))return blocked();
   const prior=captureTransitionSnapshot(ctx.path);
   if(snapshotDigest(prior)!==ctx.head.snapshotDigest)return blocked();
   const p=planAppendTransition({prior,trustedPriorDigest:ctx.head.snapshotDigest,receiptWire:wire,context:payerContext});
   if(!p)return {status:'rejected'};
   // Check full role separation before journaling an append that the
   // successor authorities could never approve. No signature is generated.
   transitionApprovalIntents({head:ctx.head,prior,receiptWire:wire,payerContext,nextDigest:p.nextDigest,witnessScope,anchorScope,issuedAt:now,expiresAt:now+1});
   journal={version:1,scope:ctx.scope,head:ctx.head,prior,receiptWire:wire.toString('base64'),payerNow:now,nextDigest:p.nextDigest,id:p.id,receiptSha256:p.receiptSha256};
   writeJournal(ctx.journalPath,journal);
  }
  if(!same(journal.head,ctx.head)||!proofFor(journal,ctx,wire,payerContext,args))return blocked();
  // Re-establish the journal's durability on resume before a potential write.
  // readJournal validated the bytes; sync the file and containing directory.
  const journalFD=openSync(ctx.journalPath,constants.O_RDONLY|constants.O_NOFOLLOW);
  try{fsyncSync(journalFD);}finally{closeSync(journalFD);}
  syncDirectory(ctx.journalPath);
  const current=snapshotDigest(captureTransitionSnapshot(ctx.path));
  if(current===journal.head.snapshotDigest){
   if(payerContext.now!==now||!verifyEpochWire(wire,payerContext)||!approvedPrior(ctx,now))return blocked();
   const db=openEpochOutbox(ctx.path);let id;try{id=db.accept(JSON.parse(wire.toString('utf8')),payerContext);}finally{db.close();}
   if(id!==journal.id)return blocked();
  }else if(current!==journal.nextDigest)return blocked();
  if(snapshotDigest(captureTransitionSnapshot(ctx.path))!==journal.nextDigest||!approvedPrior(ctx,now))return blocked();
  return {status:'staged',proposal:proposal(journal,wire)};
 });
}

// Resume only with the same journal and both explicit exact, valid approvals.
// A partially advanced distinct fork is never overwritten. The external pin
// may remain the predecessor until both roles have committed. On observing
// the exact successor external pin, both roles must ALREADY match it; no
// automatic rollback repair on the basis of a caller-selected future pin.
export function recoverVerifiedTransitionStage(args={}){
 return locked(args,ctx=>{
  const {payerContext,now,witnessScope,anchorScope,issuedAt,expiresAt}=args,wire=wireCopy(args.receiptWire);
  const j=readJournal(ctx.journalPath);
  if(!proofFor(j,ctx,wire,payerContext,args)||payerContext.now>now||
     snapshotDigest(captureTransitionSnapshot(ctx.path))!==j.nextDigest)return blocked();
  const step={prior:j.prior,receiptWire:wire,nextDigest:j.nextDigest,issuedAt,expiresAt,witnessWire:wireCopy(args.witnessWire),anchorWire:wireCopy(args.anchorWire),now};
  const proof=verifyTransitionApprovals({...step,head:j.head,payerContext,witnessScope,anchorScope});
  if(!proof)return blocked();
  const target={sequence:proof.sequence,actionHash:proof.actionHash,snapshotDigest:proof.snapshotDigest};
  const before=()=>same(ctx.head,j.head),after=()=>same(ctx.head,target);
  if(!before()&&!after())return blocked();
  const atTarget=role=>roleMatches(role,target,now),atPrior=role=>roleMatches(role,j.head,now);
  if([ctx.w,ctx.a].some(role=>!atTarget(role)&&!atPrior(role)))return blocked();
  if(after()&&(!atTarget(ctx.w)||!atTarget(ctx.a)))return blocked();
  // Recompute both approvals and CAS inside each role's own transaction;
  // no cross-file atomicity. If interrupted after one role, retry this
  // identical proof while it is fresh; already advanced roles are skipped.
  for(const role of [ctx.w,ctx.a]){
   if(atTarget(role))continue;
   if(!atPrior(role)||!role.advance(step,payerContext))return blocked();
  }
  if(!atTarget(ctx.w)||!atTarget(ctx.a)||snapshotDigest(captureTransitionSnapshot(ctx.path))!==target.snapshotDigest)return blocked();
  // Retain the journal even after agreement. Archive/finalization is a
  // separate review; the next append cannot quietly overwrite this evidence.
  return {status:after()?'anchored':'awaiting-retained-pin',pin:target};
 });
}

// Finalize only against the separately retained exact successor while both
// independent role stores and the current snapshot still agree. The archive
// is immutable cooperative fixture evidence, not an external trust anchor.
export function finalizeVerifiedTransitionStage(args={}){
 return locked(args,ctx=>{
  const {payerContext,now,witnessScope,anchorScope,issuedAt,expiresAt}=args;
  if(ctx.head.sequence===0||!approvedPrior(ctx,now))return blocked();
  const archivePath=archivePathFor(ctx);
  const active=readJournal(ctx.journalPath),existing=readCanonical(archivePath);
  if(!active&&!existing)return blocked();
  const j=active??validJournal(existing.journal);
  const wire=wireCopy(args.receiptWire),witnessWire=wireCopy(args.witnessWire),anchorWire=wireCopy(args.anchorWire);
  if(!proofFor(j,ctx,wire,payerContext,args)||payerContext.now>now||
     snapshotDigest(captureTransitionSnapshot(ctx.path))!==j.nextDigest)return blocked();
  const proof=verifyTransitionApprovals({prior:j.prior,receiptWire:wire,nextDigest:j.nextDigest,issuedAt,expiresAt,witnessWire,anchorWire,now,head:j.head,payerContext,witnessScope,anchorScope});
  if(!proof||!same(ctx.head,{sequence:proof.sequence,actionHash:proof.actionHash,snapshotDigest:proof.snapshotDigest}))return blocked();
  const key=k=>k.export({type:'spki',format:'der'}).toString('base64');
  const current=payerContext.current;
  const record={version:1,pin:ctx.head,journal:j,payerContext:{current:{principal:current.principal,keyEpoch:current.keyEpoch,ed:key(current.ed),pq:key(current.pq)},expected:payerContext.expected,now:payerContext.now},issuedAt,expiresAt,witnessWire:witnessWire.toString('base64'),anchorWire:anchorWire.toString('base64')};
  if(existing!==null&&JSON.stringify(existing)!==JSON.stringify(record))return blocked();
  if(existing===null)writeJournal(archivePath,record);
  // Resume after archive creation but before unlink. Re-establish file and
  // directory durability on both paths; never remove the archive.
  const archiveFD=openSync(archivePath,constants.O_RDONLY|constants.O_NOFOLLOW);
  try{fsyncSync(archiveFD);}finally{closeSync(archiveFD);}
  syncDirectory(archivePath);
  if(JSON.stringify(readCanonical(archivePath))!==JSON.stringify(record)||
     !ctx.filesUnchanged()||!approvedPrior(ctx,now)||
     snapshotDigest(captureTransitionSnapshot(ctx.path))!==ctx.head.snapshotDigest)return blocked();
  if(active){
   if(JSON.stringify(readJournal(ctx.journalPath))!==JSON.stringify(j))return blocked();
   unlinkSync(ctx.journalPath);
   syncDirectory(ctx.journalPath);
  }
  return {status:'finalized',pin:ctx.head};
 });
}

// TEST ONLY: exact post-append, predecessor-pinned interrupted stage review.
// This is an advisory-cooperative read, never a repair or permission to
// unlink/restart. Pre-append, successor-pinned/finalizer and partial files
// have different recovery semantics and remain blocked here.
export function reviewCooperativeVerifiedStage(args={}){return reviewCheckedStage(args,false);}
// Explicit entry point; never falls back to a legacy review on missing proof.
export function reviewExternallyAttestedVerifiedStage(args={}){return reviewCheckedStage(args,true);}
// Test-only one-use record, not permission or capability to repair.
export function recordExternallyAttestedTestRepairIntent(args={}){return reviewCheckedStage(args,true,true);}
function reviewCheckedStage(args,requireExternal,consumeRepair=false){
 return withCooperativeFixtureLease(args?.outboxPath,()=>withReviewWriterExclusion([args?.outboxPath,args?.witnessPath,args?.anchorPath],()=>{
  const {outboxPath,witnessPath,anchorPath,witnessScope,anchorScope,genesisDigest,pin,now,review,payerContext,issuedAt,expiresAt}=args;
  if(!uint(now)||!validPin(pin)||!hex(genesisDigest)||pin.sequence===Number.MAX_SAFE_INTEGER||
     (pin.sequence===0&&pin.snapshotDigest!==genesisDigest)||review?.outboxPath!==outboxPath||review.now!==now||review.archivePin!==undefined)return blocked();
  const stamped=verifyStoppedWriterReview(review);
  if(stamped.status!=='authenticated-review-only')return blocked();
  let w,a;
  try{
   // Pin the independent review roles apart from the existing transition roles
   // and payer. Same deployment, distinct principals and both public keys.
   const authorities=[witnessScope.current,anchorScope.current,payerContext.current,review.supervisorScope.current,review.reviewerScope.current];
   const deployments=[witnessScope.deployment,anchorScope.deployment,payerContext.expected.deployment,review.supervisorScope.deployment,review.reviewerScope.deployment];
   if(requireExternal){authorities.push(args.externalScope.current);deployments.push(args.externalScope.deployment);}
   if(consumeRepair){
    authorities.push(args.repairScope.current,args.replayPinScope.current,args.successorAckScope.current,args.issuerScope.current);deployments.push(args.repairScope.deployment,args.replayPinScope.deployment,args.successorAckScope.deployment,args.issuerScope.deployment);
    const old=[witnessScope,anchorScope,payerContext.expected,review.supervisorScope,review.reviewerScope,args.externalScope];
    if(old.some(x=>x.audience===args.repairScope.audience||x.policyHash===args.repairScope.policyHash)||
       [...old,args.repairScope].some(x=>x.audience===args.replayPinScope.audience||x.policyHash===args.replayPinScope.policyHash)||
       [...old,args.repairScope,args.replayPinScope].some(x=>x.audience===args.successorAckScope.audience||x.policyHash===args.successorAckScope.policyHash)||
       [...old,args.repairScope,args.replayPinScope,args.successorAckScope].some(x=>x.audience===args.issuerScope.audience||x.policyHash===args.issuerScope.policyHash))return blocked();
   }
   if(new Set(deployments).size!==1||new Set(authorities.map(x=>x.principal)).size!==authorities.length||
      ['ed','pq'].some(k=>new Set(authorities.map(x=>x[k].export({type:'spki',format:'der'}).toString('base64'))).size!==authorities.length))return blocked();
   const paths=[outboxPath,witnessPath,anchorPath];
   const fileID=p=>{if(realpathSync(p)!==p)throw Error('Exact path required');const st=lstatSync(p,{bigint:true});if(!st.isFile()||st.nlink!==1n)throw Error('Single-link file required');return st.dev+':'+st.ino;};
   const ids=paths.map(fileID);
   if(new Set(paths).size!==3||new Set(ids).size!==3)return blocked();
   w=openVerifiedTransitionHead(paths[1],'witness',witnessScope,anchorScope,genesisDigest);
   a=openVerifiedTransitionHead(paths[2],'anchor',witnessScope,anchorScope,genesisDigest);
   const ctx={path:paths[0],journalPath:paths[0]+'.transition-journal',scope:scopeID(witnessScope,anchorScope,genesisDigest),head:{...pin},w,a,filesUnchanged:()=>paths.every((p,i)=>fileID(p)===ids[i])};
   const wire=wireCopy(args.receiptWire),j=readJournal(ctx.journalPath);
   if(!j||!same(j.head,ctx.head)||!proofFor(j,ctx,wire,payerContext,args)||payerContext.now>now||!archivedPrior(ctx,args))return blocked();
   const proof=verifyTransitionApprovals({prior:j.prior,receiptWire:wire,nextDigest:j.nextDigest,issuedAt,expiresAt,witnessWire:wireCopy(args.witnessWire),anchorWire:wireCopy(args.anchorWire),now,head:j.head,payerContext,witnessScope,anchorScope});
   if(!proof||snapshotDigest(captureTransitionSnapshot(ctx.path))!==j.nextDigest)return blocked();
   const target={sequence:proof.sequence,actionHash:proof.actionHash,snapshotDigest:proof.snapshotDigest};
   const inspectRoles=()=>[w,a].map(role=>roleMatches(role,j.head,now)?'prior':roleMatches(role,target,now)?'target':'blocked');
   const roles=inspectRoles();
   if(roles.includes('blocked'))return blocked();
   // Re-read exact signed marker/journal fingerprints after the authenticated
   // append, role/head and snapshot checks. This still does not prove a fresh
   // external retained pin or power-loss durability; cooperative domain only.
   const final=verifyStoppedWriterReview(review);
   if(final.status!=='authenticated-review-only'||final.digest!==stamped.digest||!ctx.filesUnchanged()||
      JSON.stringify(readJournal(ctx.journalPath))!==JSON.stringify(j)||snapshotDigest(captureTransitionSnapshot(ctx.path))!==j.nextDigest||
      JSON.stringify(inspectRoles())!==JSON.stringify(roles)||!archivedPrior(ctx,args))return blocked();
   if(requireExternal){
    // The independently pinned signer must bind the exact revalidated prior,
    // successor, signed stopped-writer digest, role states, expected challenge
    // and supplied current time while flock and SQLite writer slots are held.
    const externalWire=wireCopy(args.externalWire);
    if(!verifyExternalPinReview({reviewDigest:stamped.digest,retainedPin:j.head,targetPin:target,roles,challenge:args.externalChallenge,scope:args.externalScope,observedAt:now,expiresAt:args.externalExpiresAt,now,wire:externalWire}))return blocked();
    if(consumeRepair){
     // Record only after exact fresh signed evidence has been independently
     // revalidated, while the original flock and protected writer slots remain.
     const stageKey=testRepairStageKey({paths,stagedId:j.id,targetPin:target});
     return recordTestRepairIntentWithIndependentIssuer({paths,stagedId:j.id,stageKey,reviewDigest:stamped.digest,retainedPin:j.head,targetPin:target,roles,
       externalWire,externalChallenge:args.externalChallenge,externalExpiresAt:args.externalExpiresAt,
       repairChallenge:args.repairChallenge,scope:args.repairScope,externalScope:args.externalScope,pinScope:args.replayPinScope,pinChallenge:args.replayPinChallenge,pinObservedAt:args.replayPinObservedAt,pinExpiresAt:args.replayPinExpiresAt,pinWire:args.replayPinWire,custodyPath:args.successorCustodyPath,ackScope:args.successorAckScope,expectedHeadDigest:args.expectedSuccessorHeadDigest,issuerScope:args.issuerScope,dispatchIntent:args.dispatchIntent,dispatchCheckpoint:args.dispatchCheckpoint,issuerPath:args.issuerPath,issuerInitialHeadDigest:args.issuerInitialHeadDigest,expectedIssuerDigest:args.expectedIssuerDigest,issuerChallenge:args.issuerChallenge,observedAt:now,expiresAt:args.repairExpiresAt,now,wire:args.repairWire});
    }
    return {status:'externally-attested-stage-review-only',digest:stamped.digest,roles};
   }
   return {status:'verified-stage-review-only',digest:stamped.digest,roles};
  }catch{return blocked();}
  finally{try{a?.close();}finally{w?.close();}}
  }));
}
