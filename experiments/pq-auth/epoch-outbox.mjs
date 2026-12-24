// Test-only atomic acceptance + pending intent record. Never executes an action or moves funds.
import {DatabaseSync} from 'node:sqlite';
import {openSync,closeSync,statSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {verifyEpoch} from './epoch-receipt.mjs';
const VERSION=1;
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const num=(n,min,max)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
function connect(path){const db=new DatabaseSync(path);db.exec('PRAGMA busy_timeout=3000; PRAGMA synchronous=FULL');return db;}
export function initializeEpochOutbox(path,cap=4096){
 if(!num(cap,1,1000000))throw Error('Invalid outbox cap');
 closeSync(openSync(path,'wx',0o600));const db=connect(path);
 try{
  db.exec("BEGIN IMMEDIATE; CREATE TABLE settings(id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, cap INTEGER NOT NULL, clock INTEGER NOT NULL); CREATE TABLE latest_keys(deployment TEXT NOT NULL, principal TEXT NOT NULL, epoch INTEGER NOT NULL, key_id TEXT NOT NULL, PRIMARY KEY(deployment,principal)) WITHOUT ROWID; CREATE TABLE outbox(id TEXT PRIMARY KEY, deployment TEXT NOT NULL, principal TEXT NOT NULL, audience TEXT NOT NULL, nonce TEXT NOT NULL, epoch INTEGER NOT NULL, key_id TEXT NOT NULL, policy_hash TEXT NOT NULL, action_hash TEXT NOT NULL, accepted_at INTEGER NOT NULL, result_hash TEXT, UNIQUE(deployment,principal,audience,nonce));");
  db.prepare('INSERT INTO settings VALUES(1,?,?,?)').run(VERSION,cap,-1);db.exec('COMMIT');
 }catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}finally{db.close();}
}
export function openEpochOutbox(path){
 if(!statSync(path).isFile())throw Error('Existing outbox required');
 const db=connect(path);
 try{
  const s=db.prepare('SELECT version,cap,clock FROM settings WHERE id=1').get();
  if(s?.version!==VERSION||!num(s.cap,1,1000000)||!num(s.clock,-1,Number.MAX_SAFE_INTEGER))throw Error('Invalid outbox settings');
  db.prepare('SELECT id,epoch,result_hash FROM outbox LIMIT 1').get();db.prepare('SELECT epoch,key_id FROM latest_keys LIMIT 1').get();
 }catch(e){db.close();throw e;}
 function accept(receipt,context){
   // Trust registry freshness and key recovery policy from the authenticated caller; not implemented here.
   if(!verifyEpoch(receipt,context))return null;
   const i=receipt.intent;
   const id=createHash('sha256').update(JSON.stringify(['zeptoverse.outbox.test.v1',i.deployment,i.principal,i.audience,i.nonce,i.keyEpoch,i.keyID,i.policyHash,i.actionHash,i.issuedAt,i.expiresAt])).digest('hex');
   db.exec('BEGIN IMMEDIATE');
   try{
     const s=db.prepare('SELECT cap,clock FROM settings WHERE id=1').get();
     const key=db.prepare('SELECT epoch,key_id FROM latest_keys WHERE deployment=? AND principal=?').get(i.deployment,i.principal);
     if(!s||context.now<s.clock||(key&&(i.keyEpoch<key.epoch||(i.keyEpoch===key.epoch&&i.keyID!==key.key_id)))||
        db.prepare('SELECT COUNT(*) AS n FROM outbox').get().n>=s.cap||
        db.prepare('SELECT 1 FROM outbox WHERE deployment=? AND principal=? AND audience=? AND nonce=?').get(i.deployment,i.principal,i.audience,i.nonce)){
         db.exec('ROLLBACK');return null;
     }
     db.prepare('INSERT INTO latest_keys VALUES(?,?,?,?) ON CONFLICT(deployment,principal) DO UPDATE SET epoch=excluded.epoch,key_id=excluded.key_id').run(i.deployment,i.principal,i.keyEpoch,i.keyID);
     db.prepare('INSERT INTO outbox VALUES(?,?,?,?,?,?,?,?,?,?,NULL)').run(id,i.deployment,i.principal,i.audience,i.nonce,i.keyEpoch,i.keyID,i.policyHash,i.actionHash,context.now);
     db.prepare('UPDATE settings SET clock=? WHERE id=1').run(context.now);
     db.exec('COMMIT');return id;
   }catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}
 }
 function pending(limit=100){
   if(!num(limit,1,1000))throw Error('Invalid pending limit');
   return db.prepare('SELECT id,action_hash,policy_hash,epoch,accepted_at FROM outbox WHERE result_hash IS NULL ORDER BY accepted_at,id LIMIT ?').all(limit);
 }
 // An inert test acknowledgement is not payment confirmation or an external result proof.
 function acknowledgeTest(id,resultHash){
   if(!hex(id)||!hex(resultHash))return false;
   db.exec('BEGIN IMMEDIATE');
   try{
     const item=db.prepare('SELECT result_hash FROM outbox WHERE id=?').get(id);
     if(!item||(item.result_hash!==null&&item.result_hash!==resultHash)){db.exec('ROLLBACK');return false;}
     if(item.result_hash===null)db.prepare('UPDATE outbox SET result_hash=? WHERE id=?').run(resultHash,id);
     db.exec('COMMIT');return true;
   }catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}
 }
 return {accept,pending,acknowledgeTest,close:()=>db.close()};
}
