// TEST ONLY: separate independently signed repair-intent consumption receipt.
// No repair capability, file removal, recovery, restart, settlement or execution.
// Only the explicit fully revalidated stage wrapper may call the recorder.
// Replayed old independently trusted pin/time contexts can authorize restored state; external latest-pin custody is required.
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {openSync,closeSync,fsyncSync,lstatSync,realpathSync,constants} from 'node:fs';
import {dirname} from 'node:path';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,verifyEpochWire} from './epoch-receipt.mjs';
import {verifyExternalPinReview} from './external-pin-review.mjs';
import {withAlignedTestRepairSuccessorGuard} from './test-successor-custody.mjs';
const DOMAIN='zeptoverse.test-repair-admission.v1';
const SCHEMA=3;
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
function independentPin(scope,externalScope,pinScope){
 const a=authority(scope),b=authority(externalScope),c=authority(pinScope);
 const key=k=>k.export({type:'spki',format:'der'}).toString('base64');
 if(a[0]!==b[0]||a[0]!==c[0]||new Set([a[3],b[3],c[3]]).size!==3||
 [scope,externalScope].some(x=>key(x.current.ed)===key(pinScope.current.ed)||key(x.current.pq)===key(pinScope.current.pq))||
 key(scope.current.ed)===key(externalScope.current.ed)||key(scope.current.pq)===key(externalScope.current.pq))throw Error('Independent replay scope required');
 return c;
}
function config(paths,scope,externalScope,pinScope){return hash([DOMAIN,'ledger-v3',domain(paths),authority(scope),authority(externalScope),independentPin(scope,externalScope,pinScope)]);}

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
export function initializeTestRepairAdmission({paths,scope,externalScope,pinScope,cap=4096}={}){
 const cfg=config(paths,scope,externalScope,pinScope),p=ledgerPath(paths);
 if(!uint(cap)||cap<1||cap>1_000_000||!sidecarsAbsent(p))throw Error('Invalid fixture ledger');
 closeSync(openSync(p,'wx',0o600));
 const db=connect(p);
 try{
  db.exec('BEGIN IMMEDIATE; CREATE TABLE settings(id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, config TEXT NOT NULL, cap INTEGER NOT NULL, clock INTEGER NOT NULL); CREATE TABLE consumed(stage_key TEXT PRIMARY KEY, challenge TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, action_hash TEXT NOT NULL, review_digest TEXT NOT NULL, external_wire_hash TEXT NOT NULL, repair_wire TEXT NOT NULL, consumed_at INTEGER NOT NULL, binding TEXT NOT NULL, ordinal INTEGER NOT NULL UNIQUE, pin_challenge TEXT NOT NULL UNIQUE, pin_expires_at INTEGER NOT NULL, pin_wire TEXT NOT NULL) WITHOUT ROWID;');
  db.prepare('INSERT INTO settings VALUES(1,?,?,?,-1)').run(SCHEMA,cfg,cap);db.exec('COMMIT');syncDir(p);
 }catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}finally{db.close();}
}
// Canonical historical binding: persist the exact signed intent preimage,
/* including the separately signed external wire. No key material in SQLite. */
function binding(a){
 return JSON.stringify([a.stagedId,a.retainedPin,a.targetPin,a.roles,Buffer.from(a.externalWire).toString('base64'),
  a.externalChallenge,a.externalExpiresAt,a.observedAt,a.expiresAt]);
}
function decodeWire(x){
 if(typeof x!=='string'||x.length>10924)throw Error('Invalid stored wire');
 const bytes=Buffer.from(x,'base64');if(bytes.toString('base64')!==x)throw Error('Noncanonical wire');wireHash(bytes);return bytes;
}
function verifiedPin(snapshot,{pinScope,pinChallenge,pinExpiresAt,now,pinWire}) {
 if(snapshot.clock>now)return false;
 const expected=testRepairReplaySnapshotIntent({snapshot,challenge:pinChallenge,pinScope,observedAt:now,expiresAt:pinExpiresAt});
 return verifyEpochWire(pinWire,{current:pinScope.current,expected,now});
}
function stepDigest(previous,row){
 return hash([DOMAIN,'snapshot-v3-step',previous,row.ordinal,row.stage_key,row.challenge,row.nonce,row.action_hash,row.review_digest,
   row.external_wire_hash,row.repair_wire,row.consumed_at,row.binding,row.pin_challenge,row.pin_expires_at,row.pin_wire]);
}
// TEST ONLY prospective observation, not an admission check or authority.
// Validate the supplied signed preimages and retained predecessor, then compute
// the exact row-derived expected successor BEFORE dispatch. Does not verify
// active stage review / current ledger alignment / historical replay uniqueness.
export function expectedTestRepairAdmissionTransition(args={}){
 try{
  const {paths,scope,externalScope,pinScope,stagedId,targetPin,predecessor,now,pinChallenge,pinExpiresAt}=args;
  independentPin(scope,externalScope,pinScope);
  if(!exact(predecessor,['status','cap','clock','count','digest'])||predecessor.status!=='verified-local-replay-snapshot-only'||
   !uint(predecessor.cap)||predecessor.cap<1||predecessor.cap>1_000_000||!uint(predecessor.count)||predecessor.count>=predecessor.cap||
   !hex(predecessor.digest)||!Number.isSafeInteger(predecessor.clock)||(predecessor.count===0?predecessor.clock!==-1:predecessor.clock<0)||
   !uint(now)||predecessor.clock>now||args.observedAt!==now||args.pinObservedAt!==now||testRepairStageKey({paths,stagedId,targetPin})!==args.stageKey||
   !hex(pinChallenge)||pinChallenge===args.repairChallenge||pinChallenge===args.externalChallenge)return blocked();
  wireHash(args.wire);wireHash(args.pinWire);
  const raw=Buffer.from(args.wire),pinWire=Buffer.from(args.pinWire),expected=testRepairAdmissionIntent(args);
  if(!verifyEpochWire(raw,{current:scope.current,expected,now})||
    !verifyExternalPinReview({reviewDigest:args.reviewDigest,retainedPin:args.retainedPin,targetPin,roles:args.roles,challenge:args.externalChallenge,
      scope:externalScope,observedAt:now,expiresAt:args.externalExpiresAt,now,wire:args.externalWire})||
    !verifiedPin(predecessor,{pinScope,pinChallenge,pinExpiresAt,now,pinWire}))return blocked();
  const row={ordinal:predecessor.count+1,stage_key:args.stageKey,challenge:args.repairChallenge,nonce:expected.nonce,action_hash:expected.actionHash,
   review_digest:args.reviewDigest,external_wire_hash:wireHash(args.externalWire),repair_wire:raw.toString('base64'),consumed_at:now,
   binding:binding(args),pin_challenge:pinChallenge,pin_expires_at:pinExpiresAt,pin_wire:pinWire.toString('base64')};
  return {status:'test-only-prospective-admission-transition',transition:{predecessor:{...predecessor},successor:{
    status:'verified-local-replay-snapshot-only',cap:predecessor.cap,clock:now,count:row.ordinal,digest:stepDigest(predecessor.digest,row)},
    entry:{ordinal:row.ordinal,stageKey:row.stage_key,actionHash:row.action_hash,predecessorWireHash:wireHash(pinWire),consumedAt:now}}};
 }catch{return blocked();}
}
function validatedSnapshot(db,paths,scope,externalScope,pinScope,cfg,includeTerminal=false){
 independentPin(scope,externalScope,pinScope);
 const s=db.prepare('SELECT version,config,cap,clock FROM settings WHERE id=1').get();
 const count=db.prepare('SELECT COUNT(*) AS n FROM consumed').get().n;
 if(!s||s.version!==SCHEMA||s.config!==cfg||!uint(s.cap)||s.cap<1||s.cap>1_000_000||
 !Number.isSafeInteger(s.clock)||s.clock< -1||!uint(count)||count>s.cap)throw Error('Invalid stored ledger');
 let digest=hash([DOMAIN,'snapshot-v3-genesis',cfg,s.cap]),latest=-1,seen=0,terminal=null;
 const challenges=new Set(),nonces=new Set(),pinChallenges=new Set(),stages=new Set();
 for(const row of db.prepare('SELECT * FROM consumed ORDER BY ordinal').iterate()){
  if(typeof row.binding!=='string'||row.binding.length>14000)throw Error('Invalid stored binding');
  const v=JSON.parse(row.binding);
  if(!Array.isArray(v)||v.length!==9||JSON.stringify(v)!==row.binding)throw Error('Noncanonical binding');
  const [stagedId,retainedPin,targetPin,roles,external,externalChallenge,externalExpiresAt,observedAt,expiresAt]=v;
  const externalWire=decodeWire(external),wire=decodeWire(row.repair_wire),pinWire=decodeWire(row.pin_wire);
  const a={paths,stagedId,stageKey:row.stage_key,reviewDigest:row.review_digest,retainedPin,targetPin,roles,externalWire,
   externalChallenge,externalExpiresAt,repairChallenge:row.challenge,scope,observedAt,expiresAt};
  if(testRepairStageKey(a)!==row.stage_key||row.consumed_at!==observedAt||row.external_wire_hash!==wireHash(externalWire)||
   row.ordinal!==seen+1||observedAt<latest||observedAt>s.clock||challenges.has(row.challenge)||nonces.has(row.nonce)||
   stages.has(row.stage_key)||pinChallenges.has(row.pin_challenge)||row.pin_challenge===row.challenge||row.pin_challenge===externalChallenge)throw Error('Historical binding mismatch');
  const expected=testRepairAdmissionIntent(a);
  if(expected.nonce!==row.nonce||expected.actionHash!==row.action_hash||
   !verifyEpochWire(wire,{current:scope.current,expected,now:observedAt})||
   !verifyExternalPinReview({reviewDigest:row.review_digest,retainedPin,targetPin,roles,challenge:externalChallenge,
     scope:externalScope,observedAt,expiresAt:externalExpiresAt,now:observedAt,wire:externalWire})||
   !verifiedPin({status:'verified-local-replay-snapshot-only',cap:s.cap,clock:latest,count:seen,digest},{
    pinScope,pinChallenge:row.pin_challenge,pinExpiresAt:row.pin_expires_at,now:observedAt,pinWire}))throw Error('Historical signature mismatch');
  challenges.add(row.challenge);nonces.add(row.nonce);stages.add(row.stage_key);pinChallenges.add(row.pin_challenge);
  const predecessor=includeTerminal?{status:'verified-local-replay-snapshot-only',cap:s.cap,clock:latest,count:seen,digest}:null;
  latest=observedAt;seen++;
  digest=stepDigest(digest,row);
  if(includeTerminal)terminal={predecessor,successor:{status:'verified-local-replay-snapshot-only',cap:s.cap,clock:latest,count:seen,digest},entry:{ordinal:row.ordinal,stageKey:row.stage_key,actionHash:row.action_hash,predecessorWireHash:wireHash(pinWire),consumedAt:row.consumed_at}};
 }
 if(seen!==count||latest!==s.clock)throw Error('Replay clock mismatch');
 const snapshot={cap:s.cap,clock:s.clock,count,digest};
 return includeTerminal?{snapshot:{status:'verified-local-replay-snapshot-only',...snapshot},transition:terminal}:snapshot;
}
/** Read-only local evidence; caller must independently retain and authenticate
 * expectedDigest if used for rollback detection. A local digest is not
 * an independent witness and is not repair permission. */
export function inspectTestRepairAdmission({paths,scope,externalScope,pinScope,expectedDigest}={}){
 let db,begun=false;
 try{
  const p=ledgerPath(paths),cfg=config(paths,scope,externalScope,pinScope);
  if(expectedDigest!==undefined&&!hex(expectedDigest)||!sidecarsAbsent(p))return blocked();
  const id=identity(p);if(domain(paths).some(x=>x.slice(1).join(':')===id.join(':')))return blocked();
  const intact=()=>JSON.stringify(identity(p))===JSON.stringify(id)&&config(paths,scope,externalScope,pinScope)===cfg;
  db=new DatabaseSync(p,{readOnly:true});db.exec('PRAGMA busy_timeout=0; BEGIN');begun=true;
  if(db.prepare('PRAGMA journal_mode').get()?.journal_mode!=='delete'||!intact()||!sidecarsAbsent(p))return blocked();
  const snapshot=validatedSnapshot(db,paths,scope,externalScope,pinScope,cfg);
  if(!intact()||!sidecarsAbsent(p)||expectedDigest!==undefined&&snapshot.digest!==expectedDigest)return blocked();
  db.exec('COMMIT');begun=false;
  return {status:'verified-local-replay-snapshot-only',...snapshot};
 }catch{return blocked();}
 finally{if(db){if(begun)try{db.exec('ROLLBACK');}catch{}db.close();}}
}
// Internal TEST-ONLY observation for the separate successor custody fixture.
// Hold the DELETE-mode read transaction over its synchronous observation/CAS.
// No local writes, no recovery authority; a late identity disagreement fails closed.
export function withTestRepairAdmissionTransitionForCustody({paths,scope,externalScope,pinScope}={},observe){
 let db,begun=false;
 try{
  if(typeof observe!=='function')return blocked();
  const p=ledgerPath(paths),cfg=config(paths,scope,externalScope,pinScope);
  if(!sidecarsAbsent(p))return blocked();
  const id=identity(p);if(domain(paths).some(x=>x.slice(1).join(':')===id.join(':')))return blocked();
  const intact=()=>JSON.stringify(identity(p))===JSON.stringify(id)&&config(paths,scope,externalScope,pinScope)===cfg;
  db=new DatabaseSync(p,{readOnly:true});db.exec('PRAGMA busy_timeout=0; BEGIN');begun=true;
  if(db.prepare('PRAGMA journal_mode').get()?.journal_mode!=='delete'||!intact()||!sidecarsAbsent(p))return blocked();
  const observation=validatedSnapshot(db,paths,scope,externalScope,pinScope,cfg,true);
  if(!intact()||!sidecarsAbsent(p))return blocked();
  const result=observe(observation);
  if(!result||typeof result.then==='function'||!intact()||!sidecarsAbsent(p))return blocked();
  db.exec('COMMIT');begun=false;return result;
 }catch{return blocked();}
 finally{if(db){if(begun)try{db.exec('ROLLBACK')}catch{}db.close();}}
}
// Separately trusted snapshot signer; no signatures/keys are generated here.
// A caller must retain its signed observation and independent challenge/time.
export function testRepairReplaySnapshotIntent({snapshot,challenge,pinScope,observedAt,expiresAt}={}){
 const id=authority(pinScope);
 if(!exact(snapshot,['status','cap','clock','count','digest'])||snapshot.status!=='verified-local-replay-snapshot-only'||
 !uint(snapshot.cap)||snapshot.cap<1||snapshot.cap>1_000_000||!uint(snapshot.count)||snapshot.count>snapshot.cap||
 !Number.isSafeInteger(snapshot.clock)||snapshot.clock< -1||!hex(snapshot.digest)||!hex(challenge)||
 !uint(observedAt)||!uint(expiresAt)||expiresAt<=observedAt||expiresAt-observedAt>300000)throw Error('Invalid replay snapshot intent');
 const actionHash=hash([DOMAIN,'independent-local-replay-snapshot-only',snapshot.digest,snapshot.cap,snapshot.clock,snapshot.count,challenge,observedAt,expiresAt,id]);
 return {domain:DOMAIN_V2,deployment:id[0],audience:id[1],policyHash:id[2],principal:id[3],keyEpoch:id[4],keyID:id[5],actionHash,
 nonce:hash([DOMAIN,'snapshot-challenge',challenge,actionHash]),issuedAt:observedAt,expiresAt};
}
export function verifyTestRepairReplaySnapshot({paths,scope,externalScope,pinScope,challenge,observedAt,expiresAt,now,wire}={}){
 try{
  if(!uint(now)||observedAt!==now)return blocked();
  independentPin(scope,externalScope,pinScope);
  const snapshot=inspectTestRepairAdmission({paths,scope,externalScope,pinScope});
  if(snapshot.status!=='verified-local-replay-snapshot-only'||snapshot.clock>now)return blocked();
  const expected=testRepairReplaySnapshotIntent({snapshot,challenge,pinScope,observedAt,expiresAt});
  if(!verifyEpochWire(wire,{current:pinScope.current,expected,now}))return blocked();
  return {status:'independently-attested-replay-snapshot-only',digest:snapshot.digest,count:snapshot.count};
 }catch{return blocked();}
}
/** Internal test-only recorder. The caller must have revalidated the full
 * external signed review while holding the cooperative and SQLite guards.
 * This recorder independently verifies exact repair signature and replay.
 * It records consumption only; no returned token is valid for any repair. */
export function recordTestRepairIntentAfterReview(args={},reserveIssuer=undefined){
 let db,begun=false;
 try{
  const {paths,stagedId,targetPin,scope,externalScope,pinScope,pinChallenge,pinExpiresAt,now,wire}=args;
  if(!uint(now)||args.observedAt!==now||testRepairStageKey({paths,stagedId,targetPin})!==args.stageKey)return blocked();
  wireHash(args.pinWire);const pinWire=Buffer.from(args.pinWire);
  if(!hex(pinChallenge)||pinChallenge===args.repairChallenge||pinChallenge===args.externalChallenge||args.pinObservedAt!==now)return blocked();
  wireHash(wire);const raw=Buffer.from(wire),expected=testRepairAdmissionIntent(args);
  if(!verifyEpochWire(raw,{current:scope.current,expected,now})||!verifyExternalPinReview({reviewDigest:args.reviewDigest,retainedPin:args.retainedPin,targetPin,roles:args.roles,challenge:args.externalChallenge,scope:externalScope,observedAt:now,expiresAt:args.externalExpiresAt,now,wire:args.externalWire}))return blocked();
  const p=ledgerPath(paths),cfg=config(paths,scope,externalScope,pinScope);
  if(!sidecarsAbsent(p))return blocked();
  const id=identity(p),protectedIDs=domain(paths).map(x=>x.slice(1).join(':'));
  if(protectedIDs.includes(id.join(':')))return blocked();
  const intact=()=>JSON.stringify(identity(p))===JSON.stringify(id)&&config(paths,scope,externalScope,pinScope)===cfg;
  if(!intact())return blocked();
  db=connect(p);
  if(!intact()||!sidecarsAbsent(p))return blocked();
  db.exec('BEGIN IMMEDIATE');begun=true;
  const s=validatedSnapshot(db,paths,scope,externalScope,pinScope,cfg);
  if(s.clock>now||s.count>=s.cap||
    !verifiedPin({status:'verified-local-replay-snapshot-only',...s},{pinScope,pinChallenge,pinExpiresAt,now,pinWire})||
    db.prepare('SELECT 1 FROM consumed WHERE stage_key=? OR challenge=? OR nonce=? OR pin_challenge=?').get(args.stageKey,args.repairChallenge,expected.nonce,pinChallenge)||!intact())return blocked();
  // Same exact predecessor in the independent acknowledged companion, held
  // stable through local COMMIT. No implicit ack, no legacy bypass.
  const predecessor={status:'verified-local-replay-snapshot-only',...s};
  const proposed=expectedTestRepairAdmissionTransition({...args,predecessor});
  if(proposed.status!=='test-only-prospective-admission-transition')return blocked();
  return withAlignedTestRepairSuccessorGuard(args,predecessor,proposed.transition,()=>{
   if(!intact())return blocked();
   db.prepare('INSERT INTO consumed VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)').run(args.stageKey,args.repairChallenge,expected.nonce,expected.actionHash,args.reviewDigest,wireHash(args.externalWire),raw.toString('base64'),now,binding(args),s.count+1,pinChallenge,pinExpiresAt,pinWire.toString('base64'));
   db.prepare('UPDATE settings SET clock=? WHERE id=1').run(now);
   const successor=validatedSnapshot(db,paths,scope,externalScope,pinScope,cfg);
   if(successor.count!==s.count+1||successor.clock!==now||successor.digest!==proposed.transition.successor.digest||!intact())return blocked();
   db.exec('COMMIT');begun=false;
   if(!intact()||!sidecarsAbsent(p))return blocked();
   return {status:'test-repair-intent-recorded-only'};
  },reserveIssuer);
 }catch{return blocked();}
 finally{if(db){if(begun)try{db.exec('ROLLBACK');}catch{}db.close();}}
}
