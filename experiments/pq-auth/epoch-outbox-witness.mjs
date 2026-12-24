// Test-only independent witness binding for a v2 outbox snapshot. No settlement or external service.
import {DatabaseSync} from 'node:sqlite';
import {statSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {verifyEpoch} from './epoch-receipt.mjs';
export const CHECKPOINT_DOMAIN='zeptoverse.epoch-outbox.checkpoint.test.v1';
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const uint=(n,min=0,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
export function epochOutboxCommitment(path){
 if(!statSync(path).isFile())throw Error('Existing database required');
 const db=new DatabaseSync(path,{readOnly:true});
 try{
  db.exec('PRAGMA query_only=ON; BEGIN');
  const s=db.prepare('SELECT version,cap,clock FROM settings WHERE id=1').get();
  if(s?.version!==1||!uint(s.cap,1,1000000)||!uint(s.clock,-1))throw Error('Invalid settings');
  const records=db.prepare('SELECT COUNT(*) AS n FROM outbox').get().n,keys=db.prepare('SELECT COUNT(*) AS n FROM latest_keys').get().n;
  if(!uint(records,0,s.cap)||!uint(keys,0,records))throw Error('Invalid row counts');
  const hash=createHash('sha256');const add=x=>hash.update(JSON.stringify(x)+'\n');
  add([CHECKPOINT_DOMAIN,s.version,s.cap,s.clock,keys,records]);
  for(const r of db.prepare('SELECT deployment,principal,epoch,key_id FROM latest_keys ORDER BY deployment,principal').iterate()){
    if(!hex(r.deployment)||!hex(r.principal)||!uint(r.epoch)||!hex(r.key_id))throw Error('Invalid key record');
    add(['key',r.deployment,r.principal,r.epoch,r.key_id]);
  }
  const latest=db.prepare('SELECT epoch,key_id FROM latest_keys WHERE deployment=? AND principal=?');
  for(const r of db.prepare('SELECT id,deployment,principal,audience,nonce,epoch,key_id,policy_hash,action_hash,accepted_at,result_hash FROM outbox ORDER BY id').iterate()){
    if(![r.id,r.deployment,r.principal,r.audience,r.nonce,r.key_id,r.policy_hash,r.action_hash].every(hex)||!uint(r.epoch)||!uint(r.accepted_at,0,s.clock)||(r.result_hash!==null&&!hex(r.result_hash)))throw Error('Invalid outbox record');
    const k=latest.get(r.deployment,r.principal);
    if(!k||k.epoch<r.epoch||(k.epoch===r.epoch&&k.key_id!==r.key_id))throw Error('Inconsistent key epoch');
    add(['intent',r.id,r.deployment,r.principal,r.audience,r.nonce,r.epoch,r.key_id,r.policy_hash,r.action_hash,r.accepted_at,r.result_hash]);
  }
  db.exec('COMMIT');return {domain:CHECKPOINT_DOMAIN,records,keys,clock:s.clock,digest:hash.digest('hex')};
 }finally{db.close();}
}
// The caller supplies the independently retained *latest* expected witness intent
// and authenticated witness authority context; never derive expected from receipt or DB.
// This checks exact snapshot equality relative to that witness, not external persistence,
// freshness beyond the caller's evidence, nor atomicity of accepting a new intent.
export function checkSignedOutboxWitness(path,receipt,context){
 try{
  if(!verifyEpoch(receipt,context))return false;
  const snapshot=epochOutboxCommitment(path);
  return snapshot.digest===context.expected.actionHash;
 }catch{return false;}
}
