// TEST ONLY: staged outbox visibility gated by an independently retained witness pin.
// No execution, money, automatic witness signing or production settlement.
// All sandbox writers must use the same staging lock. Lower-level raw APIs remain
// test-only and can bypass this wrapper; this is not an enforcement claim for them.
import {realpathSync,openSync,closeSync,unlinkSync} from 'node:fs';
import {openEpochOutbox} from './epoch-outbox.mjs';
import {epochOutboxCommitment} from './epoch-outbox-witness.mjs';
import {openWitnessChain} from './witness-chain.mjs';

const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function validPin(pin){
 return pin!==null&&typeof pin==='object'&&!Array.isArray(pin)&&Object.keys(pin).length===3&&
  Number.isSafeInteger(pin.sequence)&&pin.sequence>0&&hex(pin.actionHash)&&hex(pin.snapshotDigest);
}
const same=(head,pin)=>!!head&&validPin(pin)&&head.sequence===pin.sequence&&head.actionHash===pin.actionHash&&head.snapshotDigest===pin.snapshotDigest;
const blocked=()=>({status:'blocked'});
function locked(outboxPath,witnessPath,scope,fn){
 let lockPath,fd,result=blocked();
 try{
  const path=realpathSync(outboxPath),wpath=realpathSync(witnessPath);
  if(path===wpath)return blocked();
  lockPath=path+'.stage.lock';
  fd=openSync(lockPath,'wx',0o600);
  const witness=openWitnessChain(wpath,scope);
  try{result=fn(path,witness);}finally{witness.close();}
 }catch{result=blocked();}
 finally{
  // Only the creator removes its lock. Process death leaves a lock requiring
  // independent recovery review; never guess that another writer is dead.
  if(fd!==undefined){
   try{try{closeSync(fd);}finally{unlinkSync(lockPath);}}
   catch{result=blocked();}
  }
 }
 return result;
}
function pinnedSnapshot(path,witness,pin,now){
 if(!validPin(pin)||!same(witness.latest(now),pin))return false;
 if(epochOutboxCommitment(path).digest!==pin.snapshotDigest)return false;
 return same(witness.latest(now),pin);
}
// Callers must supply the latest pin from a trust domain independent of BOTH
// local databases. Deriving it from either database defeats dual-rollback protection.
// This records an inert pending intent, not a completed or externally authorized action.
export function stagePinnedIntent({outboxPath,witnessPath,witnessScope,pin,receipt,context}={}){
 if(!context||!Number.isSafeInteger(context.now)||!validPin(pin)||pin.sequence===Number.MAX_SAFE_INTEGER)return blocked();
 return locked(outboxPath,witnessPath,witnessScope,(path,witness)=>{
  if(!pinnedSnapshot(path,witness,pin,context.now))return blocked();
  const outbox=openEpochOutbox(path);
  let id;
  try{id=outbox.accept(receipt,context);}finally{outbox.close();}
  if(!id)return {status:'rejected'};
  const snapshotDigest=epochOutboxCommitment(path).digest;
  if(!same(witness.latest(context.now),pin))return blocked();
  // Independent witness must review the transition before signing next step.
  // A staged record alone is never visible through the pinned pending reader.
  return {status:'staged',id,proposal:{sequence:pin.sequence+1,previous:pin.actionHash,snapshotDigest}};
 });
}
// Read-only sandbox view. After staging, fail closed until witness has accepted
// a freshly signed successor AND the caller's independent pin has advanced.
export function readPinnedPending({outboxPath,witnessPath,witnessScope,pin,now,limit=100}={}){
 if(!Number.isSafeInteger(now)||!validPin(pin))return blocked();
 return locked(outboxPath,witnessPath,witnessScope,(path,witness)=>{
  if(!pinnedSnapshot(path,witness,pin,now))return blocked();
  const gate=openEpochOutbox(path);
  let pending;
  try{pending=gate.pending(limit);}finally{gate.close();}
  if(!pinnedSnapshot(path,witness,pin,now))return blocked();
  return {status:'ready',pending};
 });
}
