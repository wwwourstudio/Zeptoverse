// TEST-ONLY isolated, one outstanding admission intent retention fixture.
// The issuer stores externally signed bytes BEFORE delivery. No private key,
// repair, retry, acknowledgement, network or payment authority is present.
// A dispatch marker consumes this sole slot before lower fixture dispatch.
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {lstatSync,realpathSync,openSync,closeSync,fsyncSync,constants} from 'node:fs';
import {dirname,resolve} from 'node:path';
import {issuerID} from './receipt.mjs';
import {verifyEpochWire} from './epoch-receipt.mjs';
import {testRepairPreAckIntent,testRepairPreAckCheckpointIntent} from './test-successor-custody.mjs';
const D='zeptoverse.test-independent-issuer-retention.v1';
const blocked=()=>({status:'blocked'}),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),uint=x=>Number.isSafeInteger(x)&&x>=0;
const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b), hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const exact=(x,ks)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===ks.length&&ks.every(k=>Object.hasOwn(x,k));
function fileID(p){if(realpathSync(p)!==p)throw Error('path');const s=lstatSync(p,{bigint:true});if(!s.isFile()||s.nlink!==1n)throw Error('file identity');return [String(s.dev),String(s.ino)];}
function clean(p){for(const s of ['-journal','-wal','-shm'])try{lstatSync(p+s);return false;}catch(e){if(e.code!=='ENOENT')return false;}return true;}
function config(a){
 const p=a.issuerPath,s=a.issuerScope;
 if(typeof p!=='string'||resolve(p)!==p||realpathSync(dirname(p))!==dirname(p)||!p.endsWith('.test-independent-issuer.sqlite')||!hex(a.initialHeadDigest)||!exact(s,['deployment','audience','policyHash','current'])||!exact(s.current,['principal','keyEpoch','ed','pq'])||![s.deployment,s.audience,s.policyHash,s.current.principal].every(hex)||!uint(s.current.keyEpoch)||s.current.ed?.type!=='public'||s.current.pq?.type!=='public')throw Error('fixture scope');
 return {p,id:hash([D,'config-v2',p,a.initialHeadDigest,s.deployment,s.audience,s.policyHash,s.current.principal,s.current.keyEpoch,issuerID(s.current.ed,s.current.pq)])};
}
function dbOpen(p,readOnly=false){const db=new DatabaseSync(p,{readOnly});try{db.exec('PRAGMA busy_timeout=0');if(!readOnly)db.exec('PRAGMA synchronous=FULL');if(db.prepare('PRAGMA journal_mode').get().journal_mode!=='delete')throw Error('mode');return db;}catch(e){db.close();throw e;}}
function bytes(x){if(!(x instanceof Uint8Array)||!x.byteLength||x.byteLength>8192)throw Error('wire');return Buffer.from(x).toString('base64');}
function wire(x){if(typeof x!=='string'||x.length>10924)throw Error('wire');const b=Buffer.from(x,'base64');if(bytes(b)!==x)throw Error('wire canonical');return b;}
function encoded(i){return JSON.stringify({...i,wire:bytes(i.wire)});}
function decoded(x){if(typeof x!=='string'||x.length>16000)throw Error('binding');const a=JSON.parse(x);if(JSON.stringify(a)!==x)throw Error('canonical');return {...a,wire:wire(a.wire)};}
function checkIntent(i,a,now){
 if(!exact(i,['transition','head','challenge','observedAt','expiresAt','wire'])||i.head.digest!==a.initialHeadDigest||!verifyEpochWire(i.wire,{current:a.issuerScope.current,expected:testRepairPreAckIntent({...i,issuerScope:a.issuerScope}),now}))throw Error('intent');
}
function checkProgress(c,i,a,now){
 if(!exact(c,['progressFloor','challenge','observedAt','expiresAt','wire'])||!['intent-retained','successor-retained'].includes(c.progressFloor)||!verifyEpochWire(c.wire,{current:a.issuerScope.current,expected:testRepairPreAckCheckpointIntent({...c,intent:i,issuerScope:a.issuerScope,expectedHeadDigest:i.head.digest}),now}))throw Error('checkpoint');
}
function history(db,a,cfg){
 const s=db.prepare('SELECT * FROM settings WHERE id=1').get();
 if(!s||s.config!==cfg.id||s.version!==2||db.prepare('SELECT COUNT(*) AS n FROM settings').get().n!==1)throw Error('config');
 let digest=hash([D,'genesis',cfg.id]),i=null,c=null,dispatch=null,count=0,seen=new Set(),checkpoints=[];
 const rows=db.prepare('SELECT * FROM journal ORDER BY ordinal').iterate();
 for(const r of rows){
  if(++count!==r.ordinal||count>10000||seen.has(r.challenge))throw Error('ordinal/challenge');
  if(r.kind==='dispatch'){
   if(!i||!c||dispatch||c.progressFloor!=='intent-retained')throw Error('dispatch history');
   const marker=dispatchMarker(digest,i,c,c.observedAt),binding=JSON.stringify(marker);
   if(r.binding!==binding||r.challenge!==marker.challenge||r.observed_at!==marker.observedAt)throw Error('dispatch binding');
   digest=hash([D,'step',digest,r.kind,r.ordinal,r.binding]);if(digest!==r.digest)throw Error('digest');
   dispatch={marker,checkpoint:c,digest};seen.add(r.challenge);continue;
  }
  const x=decoded(r.binding);
  if(r.challenge!==x.challenge||r.observed_at!==x.observedAt)throw Error('metadata');
  if(count===1){if(r.kind!=='intent')throw Error('intent required');checkIntent(x,a,x.observedAt);i=x;}
  else{if(r.kind!=='checkpoint'||x.observedAt<(c??i).observedAt||(c?.progressFloor==='successor-retained'&&x.progressFloor!=='successor-retained'))throw Error('progress rollback');checkProgress(x,i,a,x.observedAt);c=x;checkpoints.push(x);}
  digest=hash([D,'step',digest,r.kind,r.ordinal,r.binding]);if(digest!==r.digest)throw Error('digest');seen.add(r.challenge);
 }
 return {digest,i,c,count,seen,checkpoints,dispatch};
}
function result(v){return {status:'test-only-independent-issuer-retained',digest:v.digest,count:v.count,intent:v.i?JSON.parse(encoded(v.i)):null,checkpoint:v.c?JSON.parse(encoded(v.c)):null,dispatch:v.dispatch?{...v.dispatch.marker,digest:v.dispatch.digest}:null};}
function dispatchMarker(digest,i,c,now){
 if(!hex(digest)||!hex(i?.challenge)||!hex(c?.challenge)||!uint(now)||c.progressFloor!=='intent-retained'||c.observedAt!==now||i.observedAt!==now)throw Error('dispatch timing');
 return {challenge:hash([D,'dispatch-once',digest,i.challenge,c.challenge]),observedAt:now,intentChallenge:i.challenge,checkpointChallenge:c.challenge,predecessorDigest:digest};
}
// Pure prospective digest, not authority: callers retain it independently
// before sending, so a lost response can be reviewed without trusting the DB.
export function expectedTestIndependentIssuerDispatchDigest({expectedDigest,count,intent,checkpoint,now}={}){
 if(!uint(count)||count<2||count>=10000)throw Error('ordinal');
 return hash([D,'step',expectedDigest,'dispatch',count+1,JSON.stringify(dispatchMarker(expectedDigest,intent,checkpoint,now))]);
}
function insertDispatch(db,v,now){
 if(v.dispatch||v.count>=10000)throw Error('already dispatched');
 const marker=dispatchMarker(v.digest,v.i,v.c,now),binding=JSON.stringify(marker),digest=hash([D,'step',v.digest,'dispatch',v.count+1,binding]);
 db.prepare('INSERT INTO journal VALUES(?,?,?,?,?,?)').run(v.count+1,'dispatch',marker.challenge,marker.observedAt,binding,digest);
 return digest;
}
function insert(db,v,kind,x){const binding=encoded(x),digest=hash([D,'step',v.digest,kind,v.count+1,binding]);db.prepare('INSERT INTO journal VALUES(?,?,?,?,?,?)').run(v.count+1,kind,x.challenge,x.observedAt,binding,digest);}
function access(a,write,fn){let db,begun=false;try{
 const cfg=config(a);if(!hex(a.expectedDigest)||!uint(a.now)||!clean(cfg.p))return blocked();
 const id=fileID(cfg.p),intact=()=>eq(id,fileID(cfg.p))&&config(a).id===cfg.id;
 db=dbOpen(cfg.p,!write);db.exec(write?'BEGIN IMMEDIATE':'BEGIN');begun=true;
 if(!intact()||!clean(cfg.p))return blocked();const v=history(db,a,cfg);
 if(v.digest!==a.expectedDigest||(v.c??v.i)?.observedAt>a.now)return blocked();
 const r=fn(db,v,cfg,intact);if(r.status==='blocked'||!intact())return blocked();db.exec('COMMIT');begun=false;if(!intact()||!clean(cfg.p))return blocked();return r;
 }catch{return blocked();}finally{if(db){if(begun)try{db.exec('ROLLBACK')}catch{}db.close();}}}
export function initializeTestIndependentIssuer(a={}){let db;try{
 const cfg=config(a);if(!clean(cfg.p))return blocked();closeSync(openSync(cfg.p,'wx',0o600));const id=fileID(cfg.p);
 db=dbOpen(cfg.p);db.exec('BEGIN IMMEDIATE; CREATE TABLE settings(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL,config TEXT NOT NULL); CREATE TABLE journal(ordinal INTEGER PRIMARY KEY,kind TEXT NOT NULL,challenge TEXT NOT NULL UNIQUE,observed_at INTEGER NOT NULL,binding TEXT NOT NULL,digest TEXT NOT NULL UNIQUE);');db.prepare('INSERT INTO settings VALUES(1,2,?)').run(cfg.id);
 const v=history(db,a,cfg);if(!eq(id,fileID(cfg.p)))throw Error('identity');db.exec('COMMIT');const fd=openSync(dirname(cfg.p),constants.O_RDONLY|constants.O_DIRECTORY);try{fsyncSync(fd);}finally{closeSync(fd);}return result(v);
 }catch{if(db)try{db.exec('ROLLBACK')}catch{}return blocked();}finally{db?.close();}}
// Explicit externally signed intent, unique active slot. Never reissue on ambiguity.
export function retainTestIndependentIssuerIntent(a={}){return access(a,true,(db,v,cfg)=>{
 if(v.count!==0||a.intent?.observedAt!==a.now)return blocked();checkIntent(a.intent,a,a.now);insert(db,v,'intent',a.intent);return result(history(db,a,cfg));});}
// New signature from separate fixture signer; the store strictly checks latest
// intent, monotonic time/progress and challenge uniqueness under its own CAS.
export function retainTestIndependentIssuerCheckpoint(a={}){return access(a,true,(db,v,cfg)=>{
 const c=a.checkpoint;if(!v.i||!c||c.observedAt!==a.now||v.seen.has(c.challenge)||c.observedAt<(v.c??v.i).observedAt||v.c?.progressFloor==='successor-retained'&&c.progressFloor!=='successor-retained')return blocked();
 checkProgress(c,v.i,a,a.now);insert(db,v,'checkpoint',c);return result(history(db,a,cfg));});}
// Reconciliation requires an independently retained exact digest. Historical
// signatures still validate after expiry; expired latest evidence is not fresh.
export function readTestIndependentIssuer(a={}){return access(a,false,(_db,v)=>{
 if(a.requireFresh===true&&(!v.c||v.c.challenge!==a.challenge||a.now>=v.c.expiresAt))return blocked();return result(v);});}

// Internal synchronous guard for the explicit retained-issuer dispatch protocol.
// Initial lock order issuer, local, custody. After exact lower admission checks
// consume issuer durably, then reacquire nonblocking while lower slots held.
// A competing issuer write in that gap denies lower dispatch. Failure after
// a durable consumption is ambiguous, never authorization to retry.
export function withTestRetainedIssuerGuard(a,floor,observe){
 const {issuerPath,expectedIssuerDigest,issuerChallenge,expectedHeadDigest,now,issuerScope}=a;
 if(typeof observe!=='function'||!['intent-retained','successor-retained'].includes(floor))return blocked();
 const args={issuerPath,issuerScope,initialHeadDigest:a.issuerInitialHeadDigest,expectedDigest:expectedIssuerDigest,now};
 return access(args,true,(db,v,cfg,intact)=>{
  if(!v.i||!v.c||v.c.progressFloor!==floor||v.c.challenge!==issuerChallenge||now>=v.c.expiresAt)return blocked();
  // Do not accidentally acquire the same file under another role.
  const protectedPaths=[...a.paths,a.paths[0]+'.test-repair-admission.sqlite',a.custodyPath];
  if(protectedPaths.includes(cfg.p)||protectedPaths.some(p=>eq(fileID(p),fileID(cfg.p))))return blocked();
  if(floor==='intent-retained'){
   const expectedCheckpoint={...a.dispatchCheckpoint,progressFloor:floor};
   const wireEqual=(x,y)=>x instanceof Uint8Array&&y instanceof Uint8Array&&Buffer.from(x).equals(Buffer.from(y));
   const same=(x,y)=>wireEqual(x?.wire,y?.wire)&&isDeepStrictEqual({...x,wire:null},{...y,wire:null});
   if(v.dispatch||v.i.head.digest!==expectedHeadDigest||!same(v.i,a.dispatchIntent)||!same(v.c,expectedCheckpoint))return blocked();
   // Invoked only after local predecessor and custody admission checks, just
   // before lower dispatch. Commit issuer first, then reacquire nonblocking
   // and revalidate exact pin while lower slots are still held. A writer race
   // during the gap denies lower dispatch; committed consumption stays final.
   let reserved=null;
   const consume=()=>{
    if(reserved||!intact())return false;
    reserved=insertDispatch(db,v,now);
    const written=history(db,args,cfg);
    if(written.digest!==reserved||written.dispatch?.digest!==reserved||!intact())return false;
    db.exec('COMMIT');
    if(!intact()||!clean(cfg.p))return false;
    db.exec('BEGIN IMMEDIATE');
    const fresh=history(db,args,cfg);
    return intact()&&clean(cfg.p)&&fresh.digest===reserved&&fresh.dispatch?.digest===reserved;
   };
   const out=observe(v.i,v.checkpoints,consume);
   return out&&out.status==='test-repair-intent-recorded-only'&&reserved?{...out,issuerDispatchDigest:reserved}:blocked();
  }
  // Strict explicit acknowledgement/handoff must match the single consumed
  // dispatch checkpoint, not any earlier independently signed checkpoint.
  if(!v.dispatch)return blocked();
  const out=observe(v.i,[v.dispatch.checkpoint]);
  return out&&typeof out.then!=='function'?out:blocked();
 });
}
