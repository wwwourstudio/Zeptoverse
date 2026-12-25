// TEST ONLY: separate independently signed repair-intent consumption receipt.
// No repair capability, file removal, recovery, restart, settlement or execution.
// Only the explicit fully revalidated stage wrapper may call the recorder.
// This local replay domain does not resist restoring/deleting its own DB.
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {openSync,closeSync,fsyncSync,lstatSync,realpathSync,constants} from 'node:fs';
import {dirname} from 'node:path';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,verifyEpochWire} from './epoch-receipt.mjs';
const DOMAIN='zeptoverse.test-repair-admission.v1';
const SCHEMA=1;
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const uint=x=>Number.isSafeInteger(x)&&x>=0;
const exact=(x,k)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===k.length&&k.every(y=>Object.hasOwn(x,y));
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const wireHash=x=>{if(!(x instanceof Uint8Array)||x.byteLength<1||x.byteLength>8192)throw Error('Invalid exact wire');return createHash('sha256').update(x).digest('hex');};
const blocked=()=>({status:'blocked'});
function identity(p){
 if(typeof p!=='string'||realpathSync(p)!==p)throw Error('Canonical fixture path required');
 const s=lstatSync(p,{bigint:true});
 if(!s.isFile()||s.nlink!==1n)throw Error('Single-link file required');
 return [String(s.dev),String(s.ino)];
}
function domain(paths){
 if(!Array.isArray(paths)||paths.length!==3||new Set(paths).size!==3)throw Error('Three protected fixture paths required');
 const ids=paths.map(identity);
 if(new Set(ids.map(x=>x.join(':'))).size!==3)throw Error('Aliased fixture');
 return paths.map((p,i)=>[p,...ids[i]]);
}
function authority(scope){
 if(!exact(scope,['deployment','audience','policyHash','current'])||!exact(scope.current,['principal','keyEpoch','ed','pq'])||
 ![scope.deployment,scope.audience,scope.policyHash,scope.current.principal].every(hex)||!uint(scope.current.keyEpoch))throw Error('Invalid fixture repair scope');
 return [scope.deployment,scope.audience,scope.policyHash,scope.current.principal,scope.current.keyEpoch,issuerID(scope.current.ed,scope.current.pq)];
}
function pin(p){
 if(!exact(p,['sequence','actionHash','snapshotDigest'])||!uint(p.sequence)||!hex(p.actionHash)||!hex(p.snapshotDigest))throw Error('Invalid pin');
 return [p.sequence,p.actionHash,p.snapshotDigest];
}
export function testRepairStageKey({paths,stagedId,targetPin}={}){
 if(!hex(stagedId))throw Error('Invalid staged identity');
 // Stable per exact stage (even if an independently signed review or
 // challenge is refreshed). Replacing a protected file changes the domain.
 return hash([DOMAIN,'stage',domain(paths),stagedId,pin(targetPin)]);
}
export function testRepairAdmissionIntent({stageKey,reviewDigest,retainedPin,targetPin,roles,externalWire,externalChallenge,externalExpiresAt,repairChallenge,scope,observedAt,expiresAt}={}){
 const id=authority(scope),prior=pin(retainedPin),target=pin(targetPin),external=wireHash(externalWire);
 if(![stageKey,reviewDigest,externalChallenge,repairChallenge].every(hex)||repairChallenge===externalChallenge||
  !uint(observedAt)||!uint(expiresAt)||!uint(externalExpiresAt)||expiresAt<=observedAt||expiresAt>externalExpiresAt||expiresAt-observedAt>300000||
  prior[0]===Number.MAX_SAFE_INTEGER||target[0]!==prior[0]+1||
  !Array.isArray(roles)||roles.length!==2||roles.some(r=>!['prior','target'].includes(r)))throw Error('Invalid repair intent');
 const actionHash=hash([DOMAIN,'record-only-no-repair',stageKey,reviewDigest,prior,target,roles,external,externalChallenge,externalExpiresAt,repairChallenge,observedAt,expiresAt,id]);
 return {domain:DOMAIN_V2,deployment:id[0],audience:id[1],policyHash:id[2],principal:id[3],keyEpoch:id[4],keyID:id[5],actionHash,
  nonce:hash([DOMAIN,'nonce',repairChallenge,stageKey,actionHash]),issuedAt:observedAt,expiresAt};
}
function ledgerPath(paths){return paths[0]+'.test-repair-admission.sqlite';}
function config(paths,scope){return hash([DOMAIN,'ledger',domain(paths),authority(scope)]);}
function sidecarsAbsent(p){
 for(const suffix of ['-journal','-wal','-shm']){
  try{lstatSync(p+suffix);return false;}catch(e){if(e.code!=='ENOENT')return false;}
 }
 return true;
}
function connect(p){
 const db=new DatabaseSync(p);
 try{
  db.exec('PRAGMA busy_timeout=0; PRAGMA synchronous=FULL');
  if(db.prepare('PRAGMA journal_mode').get()?.journal_mode!=='delete')throw Error('DELETE journal required');
  return db;
 }catch(e){db.close();throw e;}
}
function syncDir(p){const fd=openSync(dirname(p),constants.O_RDONLY|constants.O_DIRECTORY);try{fsyncSync(fd);}finally{closeSync(fd);}}
/** Explicit exclusive provisioning for this isolated fixture. No implicit
 * recreation/open-on-missing during admission, no change to protected files. */
export function initializeTestRepairAdmission({paths,scope,cap=4096}={}){
 const cfg=config(paths,scope),p=ledgerPath(paths);
 if(!uint(cap)||cap<1||cap>1_000_000||!sidecarsAbsent(p))throw Error('Invalid fixture ledger');
 closeSync(openSync(p,'wx',0o600));
 const db=connect(p);
 try{
  db.exec('BEGIN IMMEDIATE; CREATE TABLE settings(id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, config TEXT NOT NULL, cap INTEGER NOT NULL, clock INTEGER NOT NULL); CREATE TABLE consumed(stage_key TEXT PRIMARY KEY, challenge TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, action_hash TEXT NOT NULL, review_digest TEXT NOT NULL, external_wire_hash TEXT NOT NULL, repair_wire TEXT NOT NULL, consumed_at INTEGER NOT NULL) WITHOUT ROWID;');
  db.prepare('INSERT INTO settings VALUES(1,?,?,?,-1)').run(SCHEMA,cfg,cap);db.exec('COMMIT');syncDir(p);
 }catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}finally{db.close();}
}
/** Internal test-only recorder. The caller must have revalidated the full
 * external signed review while holding the cooperative and SQLite guards.
 * This recorder independently verifies exact repair signature and replay.
 * It records consumption only; no returned token is valid for any repair. */
export function recordTestRepairIntentAfterReview(args={}){
 let db,begun=false;
 try{
  const {paths,stagedId,targetPin,scope,now,wire}=args;
  if(!uint(now)||args.observedAt!==now||testRepairStageKey({paths,stagedId,targetPin})!==args.stageKey)return blocked();
  wireHash(wire);const raw=Buffer.from(wire),expected=testRepairAdmissionIntent(args);
  if(!verifyEpochWire(raw,{current:scope.current,expected,now}))return blocked();
  const p=ledgerPath(paths),cfg=config(paths,scope);
  if(!sidecarsAbsent(p))return blocked();
  const id=identity(p),protectedIDs=domain(paths).map(x=>x.slice(1).join(':'));
  if(protectedIDs.includes(id.join(':')))return blocked();
  const intact=()=>JSON.stringify(identity(p))===JSON.stringify(id)&&config(paths,scope)===cfg;
  if(!intact())return blocked();
  db=connect(p);
  if(!intact()||!sidecarsAbsent(p))return blocked();
  db.exec('BEGIN IMMEDIATE');begun=true;
  const s=db.prepare('SELECT version,config,cap,clock FROM settings WHERE id=1').get();
  const count=db.prepare('SELECT COUNT(*) AS n FROM consumed').get().n;
  if(!s||s.version!==SCHEMA||s.config!==cfg||!uint(s.cap)||s.cap<1||s.cap>1_000_000||
    !Number.isSafeInteger(s.clock)||s.clock< -1||s.clock>now||!uint(count)||count>=s.cap||
    db.prepare('SELECT 1 FROM consumed WHERE stage_key=? OR challenge=? OR nonce=?').get(args.stageKey,args.repairChallenge,expected.nonce)||!intact())return blocked();
  db.prepare('INSERT INTO consumed VALUES(?,?,?,?,?,?,?,?)').run(args.stageKey,args.repairChallenge,expected.nonce,expected.actionHash,args.reviewDigest,wireHash(args.externalWire),raw.toString('base64'),now);
  db.prepare('UPDATE settings SET clock=? WHERE id=1').run(now);
  db.exec('COMMIT');begun=false;
  if(!intact()||!sidecarsAbsent(p))return blocked();
  return {status:'test-repair-intent-recorded-only'};
 }catch{return blocked();}
 finally{if(db){if(begun)try{db.exec('ROLLBACK');}catch{}db.close();}}
}
