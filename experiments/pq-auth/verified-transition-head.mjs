// TEST ONLY: role-pinned durable admission for a verified append. Separate
// witness and anchor files independently check both approvals and commit the
// next head. No remote registry, signing, settlement or cross-file atomicity.
import {DatabaseSync} from 'node:sqlite';
import {openSync,closeSync,statSync} from 'node:fs';
import {createHash,createPublicKey} from 'node:crypto';
import {issuerID} from './receipt.mjs';
import {snapshotDigest} from './epoch-transition.mjs';
import {verifyTransitionApprovals} from './transition-approval.mjs';

const DOMAIN='zeptoverse.verified-transition-head.test.v1';
const GENESIS='0'.repeat(64);
const EVIDENCE_CAP=4*1024*1024;
const hex=x=>typeof x==='string'&&x.length===64&&/^[a-f0-9]{64}$/.test(x);
const uint=x=>Number.isSafeInteger(x)&&x>=0;
const exact=(o,k)=>o!==null&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===k.length&&k.every(x=>Object.hasOwn(o,x));
const h=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const stepKeys=['prior','receiptWire','nextDigest','issuedAt','expiresAt','witnessWire','anchorWire','now'];
const recordKeys=['head','prior','receiptWire','nextDigest','issuedAt','expiresAt','witnessWire','anchorWire','payerContext','observedAt'];
const equalHead=(a,b)=>a?.sequence===b?.sequence&&a?.actionHash===b?.actionHash&&a?.snapshotDigest===b?.snapshotDigest;

function publicKeys(current){
 if(!exact(current,['principal','keyEpoch','ed','pq'])||!hex(current.principal)||!uint(current.keyEpoch))throw Error('Invalid authority identity');
 const {principal,keyEpoch,ed,pq}=current;
 // issuerID checks explicit public algorithm identities and canonical DER.
 issuerID(ed,pq);
 return {principal,keyEpoch,ed,pq};
}
function pinScope(scope){
 if(!exact(scope,['deployment','audience','policyHash','current'])||![scope.deployment,scope.audience,scope.policyHash].every(hex))throw Error('Invalid authority scope');
 return {deployment:scope.deployment,audience:scope.audience,policyHash:scope.policyHash,current:publicKeys(scope.current)};
}
function config(role,witnessScope,anchorScope,genesisDigest){
 if(!['witness','anchor'].includes(role)||!hex(genesisDigest))throw Error('Invalid pinned role or genesis');
 const witness=pinScope(witnessScope),anchor=pinScope(anchorScope);
 const w=witness.current,a=anchor.current;
 if(witness.deployment!==anchor.deployment||witness.audience===anchor.audience||witness.policyHash===anchor.policyHash||
    w.principal===a.principal||w.ed.export({type:'spki',format:'der'}).equals(a.ed.export({type:'spki',format:'der'}))||
    w.pq.export({type:'spki',format:'der'}).equals(a.pq.export({type:'spki',format:'der'})))throw Error('Independent role authorities required');
 const identity=x=>[x.deployment,x.audience,x.policyHash,x.current.principal,x.current.keyEpoch,issuerID(x.current.ed,x.current.pq)];
 return {witness,anchor,digest:h([DOMAIN,role,identity(witness),identity(anchor),genesisDigest]),genesis:{sequence:0,actionHash:GENESIS,snapshotDigest:genesisDigest}};
}
function wireText(wire){
 if(!(wire instanceof Uint8Array)||wire.byteLength<1||wire.byteLength>8192)throw Error('Invalid wire');
 return Buffer.from(wire).toString('base64');
}
function decodeBounded(s,max){
 if(typeof s!=='string'||s.length>Math.ceil(max/3)*4)throw Error('Invalid evidence byte encoding');
 const b=Buffer.from(s,'base64');if(b.length===0||b.length>max||b.toString('base64')!==s)throw Error('Invalid evidence byte encoding');return b;
}
function savePayerContext(context){
 if(!exact(context,['current','expected','now'])||!uint(context.now))throw Error('Trusted payer context required');
 const k=publicKeys(context.current);
 return {current:{principal:k.principal,keyEpoch:k.keyEpoch,ed:k.ed.export({type:'spki',format:'der'}).toString('base64'),pq:k.pq.export({type:'spki',format:'der'}).toString('base64')},expected:context.expected,now:context.now};
}
function restorePayerContext(context){
 if(!exact(context,['current','expected','now'])||!exact(context.current,['principal','keyEpoch','ed','pq'])||!uint(context.now))throw Error('Invalid persisted payer context');
 const c=context.current,from=s=>createPublicKey({key:decodeBounded(s,4096),type:'spki',format:'der'});
 return {current:publicKeys({principal:c.principal,keyEpoch:c.keyEpoch,ed:from(c.ed),pq:from(c.pq)}),expected:context.expected,now:context.now};
}
function checkedEvidence(c,record){
 if(!exact(record,recordKeys)||!uint(record.observedAt))throw Error('Invalid transition evidence');
 const proof=verifyTransitionApprovals({head:record.head,prior:record.prior,receiptWire:decodeBounded(record.receiptWire,8192),
  payerContext:restorePayerContext(record.payerContext),nextDigest:record.nextDigest,witnessScope:c.witness,anchorScope:c.anchor,
  issuedAt:record.issuedAt,expiresAt:record.expiresAt,witnessWire:decodeBounded(record.witnessWire,8192),anchorWire:decodeBounded(record.anchorWire,8192),now:record.observedAt});
 if(!proof)throw Error('Unverified transition');
 return {sequence:proof.sequence,actionHash:proof.actionHash,snapshotDigest:proof.snapshotDigest};
}
function connect(path){const db=new DatabaseSync(path);db.exec('PRAGMA busy_timeout=3000; PRAGMA synchronous=FULL');return db;}
export function initializeVerifiedTransitionHead(path,role,witnessScope,anchorScope,genesisDigest){
 const c=config(role,witnessScope,anchorScope,genesisDigest);
 closeSync(openSync(path,'wx',0o600));const db=connect(path);
 try{
  db.exec('BEGIN IMMEDIATE; CREATE TABLE settings(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL,scope TEXT NOT NULL); CREATE TABLE head(id INTEGER PRIMARY KEY CHECK(id=1),sequence INTEGER NOT NULL,action_hash TEXT NOT NULL,snapshot_digest TEXT NOT NULL,evidence TEXT NOT NULL CHECK(length(CAST(evidence AS BLOB))<=4194304));');
  db.prepare('INSERT INTO settings VALUES(1,1,?)').run(c.digest);db.exec('COMMIT');
 }catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}finally{db.close();}
}
export function openVerifiedTransitionHead(path,role,witnessScope,anchorScope,genesisDigest){
 if(!statSync(path).isFile())throw Error('Existing independent transition-head store required');
 const c=config(role,witnessScope,anchorScope,genesisDigest),db=connect(path);
 function assertScope(){const r=db.prepare('SELECT version,scope FROM settings WHERE id=1').get();if(r?.version!==1||r.scope!==c.digest)throw Error('Pinned transition-head scope mismatch');}
 try{assertScope();db.prepare('SELECT sequence FROM head WHERE id=1').get();}catch(e){db.close();throw e;}
 function persisted(){
  assertScope();
  // Select a bounded record only; an oversized/corrupt row fails closed, not
  // silently interpreted as genesis. The second query reads a single row;
  // callers below wrap it in a read or write transaction.
  const marker=db.prepare('SELECT length(CAST(evidence AS BLOB)) AS size FROM head WHERE id=1').get();
  if(!marker)return null;
  if(!uint(marker.size)||marker.size<1||marker.size>EVIDENCE_CAP)throw Error('Persisted evidence cap exceeded');
  const row=db.prepare('SELECT sequence,action_hash,snapshot_digest,evidence FROM head WHERE id=1').get();
  if(typeof row?.evidence!=='string'||Buffer.byteLength(row.evidence)>EVIDENCE_CAP)throw Error('Invalid persisted evidence');
  const record=JSON.parse(row.evidence),pin=checkedEvidence(c,record);
  if(!equalHead(pin,{sequence:row.sequence,actionHash:row.action_hash,snapshotDigest:row.snapshot_digest}))throw Error('Corrupt persisted transition pin');
  if(record.head.sequence===0&&!equalHead(record.head,c.genesis))throw Error('Wrong genesis');
  return {pin,record};
 }
 // trustedPayerContext is independently authenticated by a registry at the
 // caller boundary. Stored public context permits historical signature
 // rechecking; this fixture does not independently establish registry trust.
 function advance(step,trustedPayerContext){
  if(!exact(step,stepKeys)||!uint(step.now)||!hex(step.nextDigest)||!uint(step.issuedAt)||!uint(step.expiresAt))return false;
  let captured;
  try{
   // Structural validation caps keys and rows before serializing a snapshot.
   // Revalidate the owned copy again in the actual transaction.
   snapshotDigest(step.prior);
   const input={prior:step.prior,receiptWire:wireText(step.receiptWire),nextDigest:step.nextDigest,issuedAt:step.issuedAt,expiresAt:step.expiresAt,witnessWire:wireText(step.witnessWire),anchorWire:wireText(step.anchorWire),payerContext:savePayerContext(trustedPayerContext),observedAt:step.now};
   const serialized=JSON.stringify(input);
   if(Buffer.byteLength(serialized)>EVIDENCE_CAP)return false;
   captured=JSON.parse(serialized);
  }catch{return false;}
  db.exec('BEGIN IMMEDIATE');
  try{
   const old=persisted(),head=old?.pin??c.genesis;
   if(captured.observedAt<(old?.record.observedAt??0)||captured.issuedAt<(old?.record.issuedAt??0)){db.exec('ROLLBACK');return false;}
   // Crucial: derive the trusted predecessor from inside the same SQLite
   // write transaction. No stale or caller-selected predecessor admitted.
   const record={head,...captured},evidence=JSON.stringify(record);
   if(Buffer.byteLength(evidence)>EVIDENCE_CAP){db.exec('ROLLBACK');return false;}
   let pin;
   try{pin=checkedEvidence(c,record);}catch{db.exec('ROLLBACK');return false;}
   db.prepare('INSERT INTO head VALUES(1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET sequence=excluded.sequence,action_hash=excluded.action_hash,snapshot_digest=excluded.snapshot_digest,evidence=excluded.evidence')
     .run(pin.sequence,pin.actionHash,pin.snapshotDigest,evidence);
   db.exec('COMMIT');return true;
  }catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}
 }
 // Explicitly distinguish an initialized, correctly scoped empty genesis
 // from expired/corrupt/unavailable evidence. Genesis is not a signed head.
 function inspect(now){
  if(!uint(now))return {status:'blocked'};
  try{
   db.exec('BEGIN');const old=persisted();db.exec('COMMIT');
   if(!old)return {status:'genesis',pin:{...c.genesis}};
   return now>=old.record.observedAt&&now<old.record.expiresAt?{status:'ready',pin:old.pin}:{status:'blocked'};
  }catch{try{db.exec('ROLLBACK')}catch{}return {status:'blocked'};}
 }
 function latest(now){const state=inspect(now);return state.status==='ready'?state.pin:null;}
 return {advance,latest,inspect,close:()=>db.close()};
}
