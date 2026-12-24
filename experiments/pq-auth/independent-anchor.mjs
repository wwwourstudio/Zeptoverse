// TEST ONLY. An independently administered anchor must retain its own durable
// head. This local file fixture is not a remote authority, recovery quorum or settlement.
import {DatabaseSync} from 'node:sqlite';
import {openSync,closeSync,statSync,realpathSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,verifyEpochWire} from './epoch-receipt.mjs';
import {GENESIS,witnessChainIntent} from './witness-chain.mjs';
import {stagePinnedIntent,readPinnedPending} from './pinned-outbox.mjs';
const DOMAIN='zeptoverse.independent-anchor.test.v1';
const hex=x=>typeof x==='string'&&x.length===64&&/^[a-f0-9]{64}$/.test(x);
const uint=(x,min=0)=>Number.isSafeInteger(x)&&x>=min;
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const rawHash=x=>createHash('sha256').update(x).digest('hex');
const same=(a,b)=>!!a&&!!b&&a.sequence===b.sequence&&a.actionHash===b.actionHash&&a.snapshotDigest===b.snapshotDigest;
const exact=(o,keys)=>o!==null&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
function pinScope(scope){
 if(!exact(scope,['deployment','audience','policyHash','current'])||!exact(scope.current,['principal','keyEpoch','ed','pq']))throw Error('Invalid authority scope');
 const {deployment,audience,policyHash,current}=scope;
 if(![deployment,audience,policyHash,current.principal].every(hex)||!uint(current.keyEpoch))throw Error('Invalid authority values');
 const keyID=issuerID(current.ed,current.pq);
 return {deployment,audience,policyHash,current:{...current},keyID};
}
function config(anchorScope,witnessScope){
 const a=pinScope(anchorScope),w=pinScope(witnessScope);
 if(a.deployment!==w.deployment||a.current.principal===w.current.principal||a.audience===w.audience||a.policyHash===w.policyHash||
    a.current.ed.export({type:'spki',format:'der'}).equals(w.current.ed.export({type:'spki',format:'der'}))||
    a.current.pq.export({type:'spki',format:'der'}).equals(w.current.pq.export({type:'spki',format:'der'})))throw Error('Anchor and witness authorities must be distinct');
 const identity=x=>[x.deployment,x.audience,x.policyHash,x.current.principal,x.current.keyEpoch,x.keyID];
 const digest=hash([DOMAIN,'scope',identity(a),identity(w)]);
 return {a,w,digest};
}
const stepKeys=['sequence','previous','snapshotDigest','issuedAt','expiresAt'];
function expected(c,step,witnessWire){
 if(!exact(step,stepKeys)||!uint(step.sequence,1)||!hex(step.previous)||!hex(step.snapshotDigest)||!uint(step.issuedAt)||!uint(step.expiresAt))throw Error('Invalid anchor step');
 const witnessExpected=witnessChainIntent(c.w,step);
 // Verify the witness signature even while constructing the separate signing intent.
 if(!verifyEpochWire(witnessWire,{current:c.w.current,expected:witnessExpected,now:step.issuedAt}))throw Error('Invalid witness receipt');
 const actionHash=hash([DOMAIN,'accept-step',c.digest,step.sequence,step.previous,step.snapshotDigest,witnessExpected.actionHash,rawHash(witnessWire)]);
 const a=c.a;
 return {witnessExpected,anchorExpected:{domain:DOMAIN_V2,deployment:a.deployment,audience:a.audience,principal:a.current.principal,keyID:a.keyID,keyEpoch:a.current.keyEpoch,policyHash:a.policyHash,actionHash,nonce:hash([DOMAIN,'nonce',actionHash]),issuedAt:step.issuedAt,expiresAt:step.expiresAt}};
}
export function anchorApprovalIntent(anchorScope,witnessScope,step,witnessWire){
 return expected(config(anchorScope,witnessScope),step,witnessWire).anchorExpected;
}
function connect(path){const db=new DatabaseSync(path);db.exec('PRAGMA busy_timeout=3000; PRAGMA synchronous=FULL');return db;}
export function initializeIndependentAnchor(path,anchorScope,witnessScope){
 const c=config(anchorScope,witnessScope);
 closeSync(openSync(path,'wx',0o600));const db=connect(path);
 try{
  db.exec('BEGIN IMMEDIATE; CREATE TABLE settings(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL,scope TEXT NOT NULL); CREATE TABLE head(id INTEGER PRIMARY KEY CHECK(id=1),sequence INTEGER NOT NULL,previous TEXT NOT NULL,snapshot_digest TEXT NOT NULL,issued_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,observed_at INTEGER NOT NULL,witness_wire BLOB NOT NULL CHECK(length(witness_wire)<=8192),anchor_wire BLOB NOT NULL CHECK(length(anchor_wire)<=8192));');
  db.prepare('INSERT INTO settings VALUES(1,1,?)').run(c.digest);db.exec('COMMIT');
 }catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}finally{db.close();}
}
export function openIndependentAnchor(path,anchorScope,witnessScope){
 if(!statSync(path).isFile())throw Error('Existing independently retained anchor required');
 const c=config(anchorScope,witnessScope),db=connect(path);
 function assertScope(){const row=db.prepare('SELECT version,scope FROM settings WHERE id=1').get();if(row?.version!==1||row.scope!==c.digest)throw Error('Anchor scope mismatch');}
 try{assertScope();db.prepare('SELECT sequence FROM head WHERE id=1').get();}catch(e){db.close();throw e;}
 function verified(step,witnessWire,anchorWire,now){
  const e=expected(c,step,witnessWire);
  if(!uint(now)||!verifyEpochWire(witnessWire,{current:c.w.current,expected:e.witnessExpected,now})||
    !verifyEpochWire(anchorWire,{current:c.a.current,expected:e.anchorExpected,now}))throw Error('Anchor authorization invalid');
  return {sequence:step.sequence,actionHash:e.witnessExpected.actionHash,snapshotDigest:step.snapshotDigest};
 }
 function persisted(){
  assertScope();const r=db.prepare('SELECT * FROM head WHERE id=1').get();
  if(!r)return null;
  const step={sequence:r.sequence,previous:r.previous,snapshotDigest:r.snapshot_digest,issuedAt:r.issued_at,expiresAt:r.expires_at};
  const pin=verified(step,r.witness_wire,r.anchor_wire,r.observed_at);
  return {pin,step,observedAt:r.observed_at,witnessWire:r.witness_wire,anchorWire:r.anchor_wire};
 }
 function advance(step,witnessWire,anchorWire,now){
  // Freeze bounded inputs before validation and write; no private keys or signing
  // inside this authority, and no trust in a client-supplied pin.
  if(!(witnessWire instanceof Uint8Array)||!(anchorWire instanceof Uint8Array)||witnessWire.byteLength>8192||anchorWire.byteLength>8192)return false;
  if(!exact(step,stepKeys))return false;
  const s={...step},w=Buffer.from(witnessWire),a=Buffer.from(anchorWire);
  try{verified(s,w,a,now);}catch{return false;}
  db.exec('BEGIN IMMEDIATE');
  try{
   const old=persisted();
   if(s.sequence!==(old?.pin.sequence??0)+1||s.previous!==(old?.pin.actionHash??GENESIS)||
      now<(old?.observedAt??0)||s.issuedAt<(old?.step.issuedAt??0)){
    db.exec('ROLLBACK');return false;
   }
   db.prepare('INSERT INTO head VALUES(1,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET sequence=excluded.sequence,previous=excluded.previous,snapshot_digest=excluded.snapshot_digest,issued_at=excluded.issued_at,expires_at=excluded.expires_at,observed_at=excluded.observed_at,witness_wire=excluded.witness_wire,anchor_wire=excluded.anchor_wire')
     .run(s.sequence,s.previous,s.snapshotDigest,s.issuedAt,s.expiresAt,now,w,a);
   db.exec('COMMIT');return true;
  }catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}
 }
 function latest(now){
  try{const old=persisted();if(!old||!uint(now)||now<old.observedAt)return null;
   return verified(old.step,old.witnessWire,old.anchorWire,now);
  }catch{return null;}
 }
 return {advance,latest,close:()=>db.close()};
}
function anchored(args,now,fn){
 try{
  if(!uint(now)||Object.hasOwn(args,'pin'))return {status:'blocked'};
  const {anchorPath,anchorScope,witnessPath,witnessScope,outboxPath}=args;
  const paths=[anchorPath,witnessPath,outboxPath].map(p=>realpathSync(p));
  if(new Set(paths).size!==3||new Set(paths.map(p=>{const st=statSync(p);return st.dev+':'+st.ino;})).size!==3)return {status:'blocked'};
  const anchor=openIndependentAnchor(paths[0],anchorScope,witnessScope);
  try{
   const pin=anchor.latest(now);if(!pin)return {status:'blocked'};
   const result=fn({...args,pin,outboxPath:paths[2],witnessPath:paths[1]});
   return same(pin,anchor.latest(now))?result:{status:'blocked'};
  }finally{anchor.close();}
 }catch{return {status:'blocked'};}
}
// Any staged data remains inert until separately witnessed AND independently
// anchored. Raw APIs are still test-only bypasses; no external effect is performed.
export function stageAnchoredIntent(args={}){return anchored(args,args?.context?.now,stagePinnedIntent);}
export function readAnchoredPending(args={}){return anchored(args,args?.now,readPinnedPending);}
