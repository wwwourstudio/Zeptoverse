// Test-only read-only checkpoint commitment for an independently stored witness.
// A matching digest establishes snapshot equality only, not freshness or atomic execution.
import {DatabaseSync} from 'node:sqlite';
import {statSync} from 'node:fs';
import {createHash,timingSafeEqual} from 'node:crypto';
const DOMAIN='zeptoverse.replay.checkpoint.test.v1';
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const int=(n,min,max)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
export function replayCheckpoint(path){
 if(!statSync(path).isFile())throw Error('Existing replay database required');
 const db=new DatabaseSync(path,{readOnly:true});
 try{
   db.exec('PRAGMA query_only=ON; BEGIN');
   const s=db.prepare('SELECT version,cap,clock FROM settings WHERE id=1').get();
   if(s?.version!==1||!int(s.cap,1,1_000_000)||!int(s.clock,-1,Number.MAX_SAFE_INTEGER))throw Error('Invalid replay settings');
   const n=db.prepare('SELECT COUNT(*) AS n FROM used').get().n;
   if(!int(n,0,s.cap))throw Error('Invalid replay count');
   const hash=createHash('sha256');hash.update(JSON.stringify([DOMAIN,s.version,s.cap,s.clock,n])+'\n');
   let count=0;
   for(const r of db.prepare('SELECT deployment,issuer,audience,nonce,intentHash,usedAt FROM used ORDER BY deployment,issuer,audience,nonce').iterate()){
     if(![r.deployment,r.issuer,r.audience,r.nonce,r.intentHash].every(hex)||!int(r.usedAt,0,s.clock))throw Error('Invalid replay row');
     hash.update(JSON.stringify([r.deployment,r.issuer,r.audience,r.nonce,r.intentHash,r.usedAt])+'\n');count++;
   }
   if(count!==n)throw Error('Inconsistent replay snapshot');
   db.exec('COMMIT');
   return {domain:DOMAIN,count,clock:s.clock,digest:hash.digest('hex')};
 }finally{db.close();}
}
// Trusted checkpoint MUST be independently fresh and obtained from an authenticated external source.
// Never fetch it from the same database or regenerate it on verification failure.
export function matchesTrustedReplayCheckpoint(path,pinned){
 try{
   if(!pinned||pinned.domain!==DOMAIN||!hex(pinned.digest)||!int(pinned.count,0,1_000_000)||!int(pinned.clock,-1,Number.MAX_SAFE_INTEGER))return false;
   const actual=replayCheckpoint(path);
   return actual.count===pinned.count&&actual.clock===pinned.clock&&timingSafeEqual(Buffer.from(actual.digest,'hex'),Buffer.from(pinned.digest,'hex'));
 }catch{return false;}
}
