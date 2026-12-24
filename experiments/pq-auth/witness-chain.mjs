// TEST ONLY: separate monotonic witness database, not a settlement or network service.
import {DatabaseSync} from 'node:sqlite';
import {openSync,closeSync,statSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,verifyEpoch} from './epoch-receipt.mjs';
import {epochOutboxCommitment} from './epoch-outbox-witness.mjs';

export const WITNESS_CHAIN_DOMAIN='zeptoverse.outbox.witness-chain.test.v1';
export const GENESIS='0'.repeat(64);
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const uint=(x,min=0)=>Number.isSafeInteger(x)&&x>=min;
const h=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
function scopeIdentity(scope){
 const {deployment,audience,policyHash,current}=scope;
 if(![deployment,audience,policyHash,current?.principal].every(hex)||!uint(current?.keyEpoch))throw Error('Invalid witness scope');
 const keyID=issuerID(current.ed,current.pq);
 return {deployment,audience,policyHash,principal:current.principal,keyEpoch:current.keyEpoch,keyID};
}
const scopeHash=s=>h([WITNESS_CHAIN_DOMAIN,'scope',s.deployment,s.audience,s.policyHash,s.principal,s.keyEpoch,s.keyID]);
export function witnessChainIntent(scope,{sequence,previous,snapshotDigest,issuedAt,expiresAt}){
 const s=scopeIdentity(scope);
 if(!uint(sequence,1)||!hex(previous)||!hex(snapshotDigest)||!uint(issuedAt)||!uint(expiresAt)||expiresAt<=issuedAt||expiresAt-issuedAt>300000)throw Error('Invalid witness chain step');
 if((sequence===1)!==(previous===GENESIS))throw Error('Invalid genesis');
 const actionHash=h([WITNESS_CHAIN_DOMAIN,'step',scopeHash(s),sequence,previous,snapshotDigest]);
 return {domain:DOMAIN_V2,...s,actionHash,nonce:h([WITNESS_CHAIN_DOMAIN,'nonce',actionHash]),issuedAt,expiresAt};
}
function connect(path){const db=new DatabaseSync(path);db.exec('PRAGMA busy_timeout=3000; PRAGMA synchronous=FULL');return db;}
export function initializeWitnessChain(path,scope){
 const expectedScope=scopeHash(scopeIdentity(scope));
 closeSync(openSync(path,'wx',0o600));const db=connect(path);
 try{
  db.exec('BEGIN IMMEDIATE; CREATE TABLE settings(id INTEGER PRIMARY KEY CHECK(id=1),scope TEXT NOT NULL,version INTEGER NOT NULL); CREATE TABLE head(id INTEGER PRIMARY KEY CHECK(id=1),sequence INTEGER NOT NULL,previous TEXT NOT NULL,snapshot_digest TEXT NOT NULL,action_hash TEXT NOT NULL,observed_at INTEGER NOT NULL,receipt TEXT NOT NULL CHECK(length(receipt)<=8192));');
  db.prepare('INSERT INTO settings VALUES(1,?,1)').run(expectedScope);
  db.exec('COMMIT');
 }catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}finally{db.close();}
}
export function openWitnessChain(path,scope){
 if(!statSync(path).isFile())throw Error('Existing independent witness database required');
 const pinned=scopeIdentity(scope);
 // Copy the trust configuration; callers must supply live independently pinned public keys.
 const trusted={deployment:pinned.deployment,audience:pinned.audience,policyHash:pinned.policyHash,current:{principal:pinned.principal,keyEpoch:pinned.keyEpoch,ed:scope.current.ed,pq:scope.current.pq}};
 const db=connect(path);
 function assertScope(){const row=db.prepare('SELECT scope,version FROM settings WHERE id=1').get();if(row?.version!==1||row.scope!==scopeHash(pinned))throw Error('Witness scope mismatch');}
 try{assertScope();db.prepare('SELECT sequence,receipt FROM head WHERE id=1').get();}catch(e){db.close();throw e;}
 function validatedHead(){
  assertScope();
  const row=db.prepare('SELECT sequence,previous,snapshot_digest,action_hash,observed_at,receipt FROM head WHERE id=1').get();
  if(!row)return null;
  if(typeof row.receipt!=='string'||row.receipt.length>8192||!uint(row.observed_at)||!hex(row.action_hash))throw Error('Invalid witness head');
  const receipt=JSON.parse(row.receipt);
  const expected=witnessChainIntent(trusted,{sequence:row.sequence,previous:row.previous,snapshotDigest:row.snapshot_digest,issuedAt:receipt?.intent?.issuedAt,expiresAt:receipt?.intent?.expiresAt});
  if(row.action_hash!==expected.actionHash||!verifyEpoch(receipt,{current:trusted.current,expected,now:row.observed_at}))throw Error('Corrupt witness head');
  return {sequence:row.sequence,previous:row.previous,snapshotDigest:row.snapshot_digest,actionHash:row.action_hash,observedAt:row.observed_at,receipt,expected};
 }
 // One writer wins a same-head compare-and-swap. No caller-provided stale head is trusted.
 function advance(step,receipt,now){
  if(!uint(now))return false;
  let expected;
  try{expected=witnessChainIntent(trusted,step);if(!verifyEpoch(receipt,{current:trusted.current,expected,now}))return false;}catch{return false;}
  db.exec('BEGIN IMMEDIATE');
  try{
   const old=validatedHead();
   if(step.sequence!==(old?.sequence??0)+1||step.previous!==(old?.actionHash??GENESIS)||
      now<(old?.observedAt??0)||expected.issuedAt<(old?.expected.issuedAt??0)){
    db.exec('ROLLBACK');return false;
   }
   db.prepare('INSERT INTO head VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET sequence=excluded.sequence,previous=excluded.previous,snapshot_digest=excluded.snapshot_digest,action_hash=excluded.action_hash,observed_at=excluded.observed_at,receipt=excluded.receipt')
      .run(step.sequence,step.previous,step.snapshotDigest,expected.actionHash,now,JSON.stringify(receipt));
   db.exec('COMMIT');return true;
  }catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}
 }
 // Read the independent database, not a receipt or sequence chosen by the outbox caller.
 function latest(now){
  try{const old=validatedHead();if(!old||!uint(now)||now<old.observedAt||!verifyEpoch(old.receipt,{current:trusted.current,expected:old.expected,now}))return null;return {sequence:old.sequence,actionHash:old.actionHash,snapshotDigest:old.snapshotDigest};}catch{return null;}
 }
 function matchesOutbox(outboxPath,now){
  try{
   const head=latest(now);if(!head||epochOutboxCommitment(outboxPath).digest!==head.snapshotDigest)return false;
   const after=latest(now);return !!after&&after.sequence===head.sequence&&after.actionHash===head.actionHash;
  }catch{return false;}
 }
 return {advance,latest,matchesOutbox,close:()=>db.close()};
}
