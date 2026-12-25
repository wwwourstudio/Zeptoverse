// TEST ONLY: read pending intent metadata, never execute or acknowledge it.
// Independent retained pin + two separately verified durable transition heads
// must agree with the exact SQLite snapshot being disclosed. The old raw and
// single-witness test APIs are intentionally separate; do not use them as this gate.
import {realpathSync,statSync,openSync} from 'node:fs';
import {releaseOwnedStageLock} from './stage-lock.mjs';
import {captureTransitionSnapshot,snapshotDigest} from './epoch-transition.mjs';
import {openVerifiedTransitionHead} from './verified-transition-head.mjs';

const hex=x=>typeof x==='string'&&x.length===64&&/^[a-f0-9]{64}$/.test(x);
const exact=(o,k)=>o!==null&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===k.length&&k.every(x=>Object.hasOwn(o,x));
const uint=(n,min=0,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
const validPin=p=>exact(p,['sequence','actionHash','snapshotDigest'])&&uint(p.sequence,1)&&hex(p.actionHash)&&hex(p.snapshotDigest);
const same=(a,b)=>validPin(a)&&validPin(b)&&a.sequence===b.sequence&&a.actionHash===b.actionHash&&a.snapshotDigest===b.snapshotDigest;
const blocked=()=>({status:'blocked'});
const cmp=(a,b)=>a<b?-1:a>b?1:0;

// The caller MUST supply a fresh, independently retained pin from a trust
// domain outside all three local files. Deriving it from either role defeats
// coordinated rollback protection. There is no such external provider yet.
export function readVerifiedTransitionPending(args={}){
 if(args===null||typeof args!=='object'||Array.isArray(args))return blocked();
 const {outboxPath,witnessPath,anchorPath,witnessScope,anchorScope,genesisDigest,pin,now,limit=100}=args;
 if(!uint(now)||!uint(limit,1,1000)||!validPin(pin)||!hex(genesisDigest))return blocked();
 const trustedPin={...pin};
 let fd,lockPath,witness,anchor,result=blocked();
 try{
  const paths=[outboxPath,witnessPath,anchorPath].map(p=>realpathSync(p));
  const fileId=p=>{const s=statSync(p,{bigint:true});if(!s.isFile())throw Error('Existing regular file required');return s.dev+':'+s.ino;};
  const ids=paths.map(fileId);
  if(new Set(paths).size!==3||new Set(ids).size!==3)return blocked();
  // Same cooperating writer lock used by the existing staged-outbox fixture.
  // Do not recover/remove another process's stale lock automatically.
  lockPath=paths[0]+'.stage.lock';fd=openSync(lockPath,'wx',0o600);
  witness=openVerifiedTransitionHead(paths[1],'witness',witnessScope,anchorScope,genesisDigest);
  anchor=openVerifiedTransitionHead(paths[2],'anchor',witnessScope,anchorScope,genesisDigest);
  const agree=()=>same(witness.latest(now),trustedPin)&&same(anchor.latest(now),trustedPin);
  if(!agree())return blocked();
  // The pending metadata MUST come from the SAME bounded read transaction
  // used to compute and validate the commitment, not a second SELECT.
  const snapshot=captureTransitionSnapshot(paths[0]);
  if(snapshotDigest(snapshot)!==trustedPin.snapshotDigest)return blocked();
  const pending=snapshot.rows.filter(row=>row[10]===null)
   .sort((a,b)=>a[9]-b[9]||cmp(a[0],b[0])).slice(0,limit)
   .map(row=>({id:row[0],action_hash:row[8],policy_hash:row[7],epoch:row[5],accepted_at:row[9]}));
  if(agree()&&paths.every((p,i)=>fileId(p)===ids[i]))result={status:'ready',pending};
 }catch{result=blocked();}
 finally{
  // Always close both handles, and only remove a lock owned by this call.
  // Cleanup failure must not return a successful result.
  try{if(anchor)anchor.close();}catch{result=blocked();}
  try{if(witness)witness.close();}catch{result=blocked();}
  if(fd!==undefined&&!releaseOwnedStageLock(lockPath,fd))result=blocked();
 }
 return result;
}
