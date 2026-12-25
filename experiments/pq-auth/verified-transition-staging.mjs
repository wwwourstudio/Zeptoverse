// TEST ONLY. Crash-journaled canonical append proposal and dual-approved,
// idempotent partial role advancement. Never executes, transfers or signs.
// Caller supplies independent latest pin, current payer context and explicit
// role approvals; no remote authority or externally fresh clock is supplied here.
import {realpathSync,statSync,openSync,closeSync,unlinkSync,writeFileSync,readSync,fsyncSync,fstatSync,constants} from 'node:fs';
import {dirname} from 'node:path';
import {createHash} from 'node:crypto';
import {issuerID} from './receipt.mjs';
import {openEpochOutbox} from './epoch-outbox.mjs';
import {captureTransitionSnapshot,snapshotDigest,planAppendTransition} from './epoch-transition.mjs';
import {verifyEpochWire} from './epoch-receipt.mjs';
import {transitionApprovalIntents,verifyTransitionApprovals} from './transition-approval.mjs';
import {openVerifiedTransitionHead} from './verified-transition-head.mjs';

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
function readJournal(path){
 let fd;
 try{fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW);}catch(e){if(e.code==='ENOENT')return null;throw e;}
 try{
  const st=fstatSync(fd);if(!st.isFile()||st.nlink!==1||!uint(st.size)||st.size<1||st.size>CAP)throw Error('Invalid staging journal');
  const data=Buffer.alloc(st.size);let used=0;
  while(used<data.length){const n=readSync(fd,data,used,data.length-used,null);if(!n)throw Error('Truncated staging journal');used+=n;}
  if(readSync(fd,Buffer.alloc(1),0,1,null)!==0)throw Error('Staging journal grew');
  const j=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(data));
  if(!exact(j,journalKeys)||j.version!==1||!validPin(j.head)||!hex(j.scope)||!uint(j.payerNow)||
     ![j.nextDigest,j.id,j.receiptSha256].every(hex)||typeof j.receiptWire!=='string'||
     j.receiptWire.length>10924||!data.equals(Buffer.from(JSON.stringify(j))))throw Error('Invalid canonical staging journal');
  return j;
 }finally{closeSync(fd);}
}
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
  if(fd!==undefined){try{try{closeSync(fd);}finally{unlinkSync(lockPath);}}catch{result=blocked();}}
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
function proposal(j,wire){return {head:j.head,prior:j.prior,receiptWire:wire,nextDigest:j.nextDigest,id:j.id};}

// Save the canonical inert proposal *before* modifying the outbox. Caller
// may retry exactly the same journal after interruption. If the append never
// happened and the original acceptance clock has passed, fail closed: this
// fixture does not invent a historical authorization timestamp.
export function stageVerifiedTransition(args={}){
 return locked(args,ctx=>{
  const {payerContext,now,witnessScope,anchorScope}=args,wire=wireCopy(args.receiptWire);
  if(!approvedPrior(ctx,now)||!uint(payerContext?.now)||payerContext.now>now)return blocked();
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
