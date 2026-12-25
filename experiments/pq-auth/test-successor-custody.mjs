// TEST ONLY. Independently signed successor observation in an isolated fixture.
// No authority to record an admission, repair, clear a marker, restart or settle.
// The caller must independently retain the newest expected head and trusted time.
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {openSync,closeSync,fsyncSync,lstatSync,realpathSync,constants} from 'node:fs';
import {dirname,resolve} from 'node:path';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,verifyEpochWire} from './epoch-receipt.mjs';
import {withTestRepairAdmissionTransitionForCustody,recordTestRepairIntentAfterReview} from './test-repair-admission.mjs';
import {withTestRetainedIssuerGuard} from './test-independent-issuer.mjs';
const D='zeptoverse.test-successor-custody.v1', SNAP='verified-local-replay-snapshot-only', HEAD='test-only-successor-custody-head';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const wh=x=>{if(!(x instanceof Uint8Array)||!x.byteLength||x.byteLength>8192)throw Error('wire');return createHash('sha256').update(x).digest('hex');};
const exact=(x,ks)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===ks.length&&ks.every(k=>Object.hasOwn(x,k));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),uint=x=>Number.isSafeInteger(x)&&x>=0;
const blocked=()=>({status:'blocked'}),eq=(x,y)=>JSON.stringify(x)===JSON.stringify(y);
function scopeID(s){if(!exact(s,['deployment','audience','policyHash','current'])||!exact(s.current,['principal','keyEpoch','ed','pq'])||![s.deployment,s.audience,s.policyHash,s.current.principal].every(hex)||!uint(s.current.keyEpoch)||s.current.ed?.type!=='public'||s.current.pq?.type!=='public')throw Error('scope');return [s.deployment,s.audience,s.policyHash,s.current.principal,s.current.keyEpoch,issuerID(s.current.ed,s.current.pq)];}
function roles(a){const scopes=[a.scope,a.externalScope,a.pinScope,a.ackScope],ids=scopes.map(scopeID),key=k=>k.export({type:'spki',format:'der'}).toString('base64');if(new Set(ids.map(x=>x[0])).size!==1||new Set(ids.map(x=>x[3])).size!==4||new Set(scopes.map(s=>key(s.current.ed))).size!==4||new Set(scopes.map(s=>key(s.current.pq))).size!==4||ids.slice(0,3).some(x=>x[1]===ids[3][1]||x[2]===ids[3][2]))throw Error('independent acknowledgement role');return ids;}
function identity(p){if(typeof p!=='string'||realpathSync(p)!==p)throw Error('canonical path');const s=lstatSync(p,{bigint:true});if(!s.isFile()||s.nlink!==1n)throw Error('regular single-link file');return [String(s.dev),String(s.ino)];}
function pathConfig(a){const {paths,custodyPath:p}=a;if(!Array.isArray(paths)||paths.length!==3||new Set(paths).size!==3||typeof p!=='string'||resolve(p)!==p||realpathSync(dirname(p))!==dirname(p)||!p.endsWith('.test-successor-custody.sqlite'))throw Error('fixture paths');const local=[...paths,paths[0]+'.test-repair-admission.sqlite'];if(local.includes(p))throw Error('alias path');const ids=local.map(identity);if(new Set(ids.map(x=>x.join(':'))).size!==4)throw Error('alias');return {p,ids,config:hash([D,'config',local.map((x,i)=>[x,...ids[i]]),p,roles(a),independentIssuer(a)])};}
function absent(p){for(const s of ['-journal','-wal','-shm'])try{lstatSync(p+s);return false;}catch(e){if(e.code!=='ENOENT')return false;}return true;}
function open(p,readOnly=false){const db=new DatabaseSync(p,{readOnly});try{db.exec('PRAGMA busy_timeout=0');if(!readOnly)db.exec('PRAGMA synchronous=FULL');if(db.prepare('PRAGMA journal_mode').get()?.journal_mode!=='delete')throw Error('journal');return db;}catch(e){db.close();throw e;}}
function syncDir(p){const fd=openSync(dirname(p),constants.O_RDONLY|constants.O_DIRECTORY);try{fsyncSync(fd);}finally{closeSync(fd);}}
function snap(s){if(!exact(s,['status','cap','clock','count','digest'])||s.status!==SNAP||!uint(s.cap)||s.cap<1||s.cap>1_000_000||!uint(s.count)||s.count>s.cap||!hex(s.digest)||!Number.isSafeInteger(s.clock)||(s.count===0?s.clock!==-1:s.clock<0))throw Error('snapshot');return [s.cap,s.clock,s.count,s.digest];}
function unsnap(x){if(!Array.isArray(x)||x.length!==4)throw Error('snapshot binding');const s={status:SNAP,cap:x[0],clock:x[1],count:x[2],digest:x[3]};snap(s);return s;}
function transition(t){if(!exact(t,['predecessor','successor','entry'])||!exact(t.entry,['ordinal','stageKey','actionHash','predecessorWireHash','consumedAt']))throw Error('transition');const a=snap(t.predecessor),b=snap(t.successor),e=t.entry;if(a[0]!==b[0]||b[2]!==a[2]+1||b[1]<a[1]||b[3]===a[3]||e.ordinal!==b[2]||e.consumedAt!==b[1]||![e.stageKey,e.actionHash,e.predecessorWireHash].every(hex))throw Error('successor');return [a,b,[e.ordinal,e.stageKey,e.actionHash,e.predecessorWireHash,e.consumedAt]];}
function untransition(t){if(!Array.isArray(t)||t.length!==3||!Array.isArray(t[2])||t[2].length!==5)throw Error('transition binding');const [ordinal,stageKey,actionHash,predecessorWireHash,consumedAt]=t[2],x={predecessor:unsnap(t[0]),successor:unsnap(t[1]),entry:{ordinal,stageKey,actionHash,predecessorWireHash,consumedAt}};transition(x);return x;}
function head(h){if(!exact(h,['status','digest','snapshot','clock'])||h.status!==HEAD||!hex(h.digest)||!Number.isSafeInteger(h.clock)||(h.snapshot.count===0?h.clock!==-1:h.clock<h.snapshot.clock))throw Error('head');return [h.digest,snap(h.snapshot),h.clock];}
function verifyWire(raw,expected,ackScope,now){wh(raw);return verifyEpochWire(raw,{current:ackScope.current,expected,now});}
export function testRepairSuccessorAckIntent({transition:t,head:h,challenge,ackScope,observedAt,expiresAt}={}){
 const id=scopeID(ackScope),tr=transition(t),hd=head(h);
 if(!eq(tr[0],hd[1])||!hex(challenge)||!uint(observedAt)||observedAt<h.clock||observedAt<t.successor.clock||!uint(expiresAt)||expiresAt<=observedAt||expiresAt-observedAt>300000)throw Error('ack timing/predecessor');
 const actionHash=hash([D,'acknowledge-only-no-repair',hd,tr,challenge,observedAt,expiresAt,id]);return {domain:DOMAIN_V2,deployment:id[0],audience:id[1],policyHash:id[2],principal:id[3],keyEpoch:id[4],keyID:id[5],actionHash,nonce:hash([D,'nonce',challenge,actionHash]),issuedAt:observedAt,expiresAt};
}
function nextHead(a,wire){const i=testRepairSuccessorAckIntent(a);if(!verifyWire(wire,i,a.ackScope,a.observedAt))throw Error('signature');return {status:HEAD,digest:hash([D,'step',head(a.head),transition(a.transition),a.challenge,a.observedAt,a.expiresAt,wh(wire)]),snapshot:a.transition.successor,clock:a.observedAt};}
// Independently retain the proposed exact signed successor head before sending.
// It permits read-only reconciliation if the reply is lost; no authority token.
export function expectedTestRepairSuccessorHead(a){return nextHead(a,a.wire);}
function genesis(config,snapshot){const x=snap(snapshot);if(x[2]!==0)throw Error('genesis');return {status:HEAD,digest:hash([D,'genesis',config,x]),snapshot,clock:-1};}
function readHistory(db,cfg,a,includePrevious=false){const ackScope=a.ackScope;const s=db.prepare('SELECT * FROM settings WHERE id=1').get();if(db.prepare('SELECT COUNT(*) AS n FROM settings').get().n!==1||!s||s.version!==2||s.config!==cfg||typeof s.genesis!=='string'||s.genesis.length>500)throw Error('configuration');const g=JSON.parse(s.genesis);if(JSON.stringify(g)!==s.genesis)throw Error('genesis binding');let h=genesis(cfg,unsnap(g)),previous=null,count=0;const seen=new Set(),dispatchChallenges=new Set();for(const row of db.prepare('SELECT * FROM acknowledgements ORDER BY ordinal').iterate()){
 if(++count!==row.ordinal||count>h.snapshot.cap||seen.has(row.challenge)||typeof row.binding!=='string'||row.binding.length>2000||typeof row.wire!=='string'||row.wire.length>10924)throw Error('history');const binding=JSON.parse(row.binding);if(JSON.stringify(binding)!==row.binding)throw Error('binding');const t=untransition(binding),raw=Buffer.from(row.wire,'base64');const dispatched=readDispatch(db,h,a,dispatchChallenges);if(!dispatched||!eq(transition(dispatched.transition),transition(t)))throw Error('ack without exact dispatch');if(raw.toString('base64')!==row.wire)throw Error('wire encoding');previous=h;h=nextHead({transition:t,head:h,challenge:row.challenge,observedAt:row.observed_at,expiresAt:row.expires_at,ackScope},raw);if(h.digest!==row.head_digest)throw Error('stored head');seen.add(row.challenge);
 }const pending=readDispatch(db,h,a,dispatchChallenges);if(db.prepare('SELECT COUNT(*) AS n FROM dispatches').get().n!==count+(pending?1:0))throw Error('dispatch history count');return includePrevious?{head:h,previous,pending}:h;}
const aligned=(h)=>({status:'test-only-successor-acknowledged',head:h});
function reconcile(obs,h,pending){if(eq(snap(obs.snapshot),snap(h.snapshot)))return pending?{status:'test-only-dispatched-intent-outcome-unknown',head:h}:aligned(h);if(pending&&obs.transition&&eq(transition(obs.transition),transition(pending.transition))&&eq(snap(obs.transition.predecessor),snap(h.snapshot))&&eq(snap(obs.transition.successor),snap(obs.snapshot)))return {status:'test-only-awaiting-successor-acknowledgement',head:h,transition:obs.transition};return blocked();}
function access(a,write,fn){
 try{const cfg=pathConfig(a);if(!hex(a.expectedHeadDigest)||!uint(a.now)||!absent(cfg.p))return blocked();const id=identity(cfg.p);if(cfg.ids.some(x=>eq(x,id)))return blocked();const intact=()=>eq(identity(cfg.p),id)&&pathConfig(a).config===cfg.config;
 return withTestRepairAdmissionTransitionForCustody(a,obs=>{let db,begun=false;try{if(!intact()||!absent(cfg.p))return blocked();db=open(cfg.p,!write);db.exec(write?'BEGIN IMMEDIATE':'BEGIN');begun=true;if(!intact()||!absent(cfg.p))return blocked();const {head:h,pending}=readHistory(db,cfg.config,a,true);if(h.digest!==a.expectedHeadDigest||h.clock>a.now||obs.snapshot.clock>a.now||pending&&pending.transition.entry.consumedAt>a.now)return blocked();const r=fn(db,obs,h,pending);if(r.status==='blocked'||!intact()||write&&!eq(head(readHistory(db,cfg.config,a)),head(r.head)))return blocked();db.exec('COMMIT');begun=false;if(!intact()||!absent(cfg.p))return blocked();return r;}finally{if(db){if(begun)try{db.exec('ROLLBACK')}catch{}db.close();}}});
 }catch{return blocked();}}
// Explicit genesis only; never create missing custody during reconciliation.
export function initializeTestRepairSuccessorCustody(a={}){try{const cfg=pathConfig(a);if(!absent(cfg.p))return blocked();return withTestRepairAdmissionTransitionForCustody(a,obs=>{if(obs.snapshot.count!==0||obs.transition!==null)return blocked();const h=genesis(cfg.config,obs.snapshot);closeSync(openSync(cfg.p,'wx',0o600));const id=identity(cfg.p),intact=()=>eq(identity(cfg.p),id)&&pathConfig(a).config===cfg.config;if(cfg.ids.some(x=>eq(x,id))||!intact())return blocked();const db=open(cfg.p);try{if(!intact()||!absent(cfg.p))return blocked();db.exec('BEGIN IMMEDIATE; CREATE TABLE settings(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL,config TEXT NOT NULL,genesis TEXT NOT NULL); CREATE TABLE acknowledgements(ordinal INTEGER PRIMARY KEY,challenge TEXT NOT NULL UNIQUE,observed_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,binding TEXT NOT NULL,wire TEXT NOT NULL,head_digest TEXT NOT NULL UNIQUE); CREATE TABLE dispatches(ordinal INTEGER PRIMARY KEY, intent_challenge TEXT NOT NULL UNIQUE, checkpoint_challenge TEXT NOT NULL UNIQUE, binding TEXT NOT NULL);');db.prepare('INSERT INTO settings VALUES(1,2,?,?)').run(cfg.config,JSON.stringify(snap(obs.snapshot)));if(!intact()||!eq(head(readHistory(db,cfg.config,a)),head(h)))throw Error('custody genesis mismatch');db.exec('COMMIT');syncDir(cfg.p);if(!intact()||!absent(cfg.p))return blocked();return aligned(h);}catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}finally{db.close();}});}catch{return blocked();}}
// Read only. The exact externally retained latest/prospective head is required.
export function reconcileTestRepairSuccessorCustody(a={}){return access(a,false,(_db,obs,h,pending)=>reconcile(obs,h,pending));}
// Append independent signed observation only. Never grants any admission/repair.
export function recordTestRepairSuccessorAcknowledgement(a={}){return recordAcknowledgement(a,null);}
function recordAcknowledgement(a,issuerIntent,checkpoints){return access(a,true,(db,obs,h,dispatch)=>{if(issuerIntent&&!sameRetainedDispatch(dispatch,issuerIntent,checkpoints))return blocked();if(a.observedAt!==a.now||!(a.wire instanceof Uint8Array))return blocked();const pending=reconcile(obs,h,dispatch);if(pending.status!=='test-only-awaiting-successor-acknowledgement')return blocked();const args={transition:pending.transition,head:h,challenge:a.challenge,observedAt:a.observedAt,expiresAt:a.expiresAt,ackScope:a.ackScope},newHead=nextHead(args,a.wire);db.prepare('INSERT INTO acknowledgements VALUES(?,?,?,?,?,?,?)').run(newHead.snapshot.count,a.challenge,a.observedAt,a.expiresAt,JSON.stringify(transition(pending.transition)),Buffer.from(a.wire).toString('base64'),newHead.digest);return aligned(newHead);});}

// Internal TEST ONLY guard. Caller already holds the local admission writer
// transaction and supplies its exact validated predecessor. Take custody's
// writer reservation SECOND, hold across synchronous local commit, never
// write an acknowledgement here. Both sides fail on contention (timeout 0).
export function withAlignedTestRepairSuccessorGuard(a,snapshot,t,record,reserveIssuer=undefined){
 let db,begun=false;
 try{
  if(typeof record!=='function'||!hex(a.expectedHeadDigest)||!uint(a.now))return blocked();
  const cfg=pathConfig(a);if(!absent(cfg.p))return blocked();
  const id=identity(cfg.p);if(cfg.ids.some(x=>eq(x,id)))return blocked();
  const intact=()=>eq(identity(cfg.p),id)&&pathConfig(a).config===cfg.config;
  db=open(cfg.p);db.exec('BEGIN IMMEDIATE');begun=true;
  if(!intact()||!absent(cfg.p))return blocked();
  const {head:h,pending}=readHistory(db,cfg.config,a,true);
  if(h.digest!==a.expectedHeadDigest||h.clock>a.now||snapshot.clock>a.now||!eq(snap(h.snapshot),snap(snapshot))||pending)return blocked();
  const evidence=dispatchBinding(a,h,t);
  if(reserveIssuer!==undefined&&(typeof reserveIssuer!=='function'||reserveIssuer()!==true))return blocked();
  if(!intact()||!absent(cfg.p))return blocked();
  db.prepare('INSERT INTO dispatches VALUES(?,?,?,?)').run(t.entry.ordinal,a.dispatchIntent.challenge,a.dispatchCheckpoint.challenge,evidence);
  const committed=readHistory(db,cfg.config,a,true);if(!committed.pending||!eq(transition(committed.pending.transition),transition(t))||!intact())return blocked();
  // Consume BEFORE local dispatch, durably. A crash or denied local append
  // after this commit deliberately leaves an ambiguous blocked predecessor.
  db.exec('COMMIT');begun=false;
  if(!intact()||!absent(cfg.p))return blocked();
  db.exec('BEGIN IMMEDIATE');begun=true;
  const fresh=readHistory(db,cfg.config,a,true);
  if(!intact()||!eq(head(fresh.head),head(h))||!fresh.pending||fresh.pending.binding!==evidence)return blocked();
  const result=record();
  if(!result||typeof result.then==='function'||result.status!=='test-repair-intent-recorded-only'||!intact()||!absent(cfg.p)||!eq(head(readHistory(db,cfg.config,a)),head(h)))return blocked();
  // No acknowledgement appended. The separately durable dispatch evidence remains. A successfully committed local record leaves
  // the companion one step behind until independently signed and retained.
  db.exec('ROLLBACK');begun=false;
  return result;
 }catch{return blocked();}
 finally{if(db){if(begun)try{db.exec('ROLLBACK')}catch{}db.close();}}
}

// TEST ONLY independent external-witness evidence envelope. It supplies no
// repair/admission authority. Fresh trusted challenge/time and monotonic
// progress floor MUST come from independently retained issuer context.
const WIT='zeptoverse.test-pre-ack-witness.v1';
function independentIssuer(a){
 const ids=roles(a),issuer=scopeID(a.issuerScope),key=k=>k.export({type:'spki',format:'der'}).toString('base64');
 if(ids.some(x=>x[0]!==issuer[0]||x[1]===issuer[1]||x[2]===issuer[2]||x[3]===issuer[3])||
 [a.scope,a.externalScope,a.pinScope,a.ackScope].some(s=>key(s.current.ed)===key(a.issuerScope.current.ed)||key(s.current.pq)===key(a.issuerScope.current.pq)))throw Error('independent issuer');
 return issuer;
}
function witnessIntent(action,id,challenge,observedAt,expiresAt){
 const actionHash=hash(action);
 return {domain:DOMAIN_V2,deployment:id[0],audience:id[1],policyHash:id[2],principal:id[3],keyEpoch:id[4],keyID:id[5],actionHash,nonce:hash([WIT,'nonce',challenge,actionHash]),issuedAt:observedAt,expiresAt};
}
function timing(challenge,observedAt,expiresAt){if(!hex(challenge)||!uint(observedAt)||!uint(expiresAt)||expiresAt<=observedAt||expiresAt-observedAt>300000)throw Error('witness timing');}
export function testRepairPreAckIntent({transition:t,head:h,issuerScope,challenge,observedAt,expiresAt}={}){
 const id=scopeID(issuerScope),tr=transition(t),hd=head(h);timing(challenge,observedAt,expiresAt);
 if(!eq(tr[0],hd[1])||observedAt!==t.entry.consumedAt||observedAt<h.clock)throw Error('prospective head');
 return witnessIntent([WIT,'retain-before-dispatch-no-authority',id,hd,tr,challenge,observedAt,expiresAt],id,challenge,observedAt,expiresAt);
}
function retainedIntent(intent,issuerScope){
 if(!exact(intent,['transition','head','challenge','observedAt','expiresAt','wire']))throw Error('retained intent fields');
 const expected=testRepairPreAckIntent({...intent,issuerScope});wh(intent.wire);
 if(!verifyEpochWire(intent.wire,{current:issuerScope.current,expected,now:intent.observedAt}))throw Error('historical retained intent signature');
 return expected;
}
export function testRepairPreAckCheckpointIntent({intent,issuerScope,expectedHeadDigest,progressFloor,challenge,observedAt,expiresAt}={}){
 const id=scopeID(issuerScope),old=retainedIntent(intent,issuerScope);timing(challenge,observedAt,expiresAt);
 if(challenge===intent.challenge||observedAt<intent.observedAt||!hex(expectedHeadDigest)||
 !['intent-retained','successor-retained','acknowledged'].includes(progressFloor))throw Error('checkpoint scope');
 return witnessIntent([WIT,'fresh-retained-progress-no-authority',id,old.actionHash,wh(intent.wire),
  expectedHeadDigest,progressFloor,challenge,observedAt,expiresAt],id,challenge,observedAt,expiresAt);
}
// Read only under the same local-first / companion-second lock order.
// A retained intent with only predecessor visible is ambiguous, NOT retry permission.
export function reconcileTestRepairPreAckWitness(a={}){
 try{
  independentIssuer(a);
  if(!uint(a.now)||a.observedAt!==a.now)return blocked();
  const intent=a.intent,expected=testRepairPreAckCheckpointIntent(a);
  if(!verifyEpochWire(a.wire,{current:a.issuerScope.current,expected,now:a.now}))return blocked();
  return access(a,false,(db,obs,h,pending)=>{
   const t=intent.transition,prior=intent.head;
   const exactCommitted=obs.transition!==null&&eq(transition(obs.transition),transition(t))&&eq(snap(obs.snapshot),snap(t.successor));
   if(eq(head(h),head(prior))){
    if(pending&&!eq(transition(pending.transition),transition(t)))return blocked();
    if(eq(snap(obs.snapshot),snap(t.predecessor))&&a.progressFloor==='intent-retained')
     return {status:'test-only-retained-intent-outcome-unknown',head:h};
    if(pending&&exactCommitted&&a.progressFloor!=='acknowledged')
     return {status:'test-only-retained-intent-committed-awaiting-acknowledgement',head:h,transition:obs.transition};
    return blocked();
   }
   if(exactCommitted&&eq(snap(h.snapshot),snap(t.successor))){
    const history=readHistory(db,pathConfig(a).config,a,true);
    if(history.previous&&eq(head(history.previous),head(prior))&&eq(head(history.head),head(h)))
     return {status:'test-only-retained-intent-acknowledged',head:h,transition:obs.transition};
   }
   return blocked();
  });
 }catch{return blocked();}
}

/* Exact independently signed dispatch and fresh issuer checkpoint are required
 * for this test-only admission. Local custody table is a stand-in for durable
 * external retention; restoring ALL stores and trusted context remains out
 * of scope. Never return an authority token or allow retry of pending intent. */
function unhead(x){if(!Array.isArray(x)||x.length!==3)throw Error('head binding');const h={status:HEAD,digest:x[0],snapshot:unsnap(x[1]),clock:x[2]};head(h);return h;}
function dispatchBinding(a,h,t){
 independentIssuer(a);
 const i=a.dispatchIntent,c=a.dispatchCheckpoint;
 if(!i||!c||!exact(c,['challenge','observedAt','expiresAt','wire'])||
 !eq(head(i.head),head(h))||!eq(transition(i.transition),transition(t))||
 i.observedAt!==a.now||c.observedAt!==a.now||c.expiresAt>i.expiresAt||
 i.expiresAt>a.expiresAt||i.expiresAt>a.pinExpiresAt||i.expiresAt>a.externalExpiresAt||
 new Set([i.challenge,c.challenge,a.externalChallenge,a.repairChallenge,a.pinChallenge]).size!==5)throw Error('dispatch preimage');
 retainedIntent(i,a.issuerScope);
 const expected=testRepairPreAckCheckpointIntent({intent:i,issuerScope:a.issuerScope,expectedHeadDigest:h.digest,progressFloor:'intent-retained',...c});
 if(!verifyWire(c.wire,expected,a.issuerScope,a.now))throw Error('fresh dispatch checkpoint');
 return JSON.stringify([head(h),transition(t),i.challenge,i.observedAt,i.expiresAt,Buffer.from(i.wire).toString('base64'),c.challenge,c.observedAt,c.expiresAt,Buffer.from(c.wire).toString('base64')]);
}
function decodeDispatchWire(raw){if(typeof raw!=='string'||raw.length>10924)throw Error('dispatch wire');const bytes=Buffer.from(raw,'base64');if(bytes.toString('base64')!==raw)throw Error('dispatch encoding');wh(bytes);return bytes;}
function readDispatch(db,h,a,seen){
 const row=db.prepare('SELECT * FROM dispatches WHERE ordinal=?').get(h.snapshot.count+1);
 if(!row)return null;
 if(typeof row.binding!=='string'||row.binding.length>26000)throw Error('dispatch binding');
 const b=JSON.parse(row.binding);if(!Array.isArray(b)||b.length!==10||JSON.stringify(b)!==row.binding)throw Error('dispatch canonical');
 const i={head:unhead(b[0]),transition:untransition(b[1]),challenge:b[2],observedAt:b[3],expiresAt:b[4],wire:decodeDispatchWire(b[5])};
 const c={challenge:b[6],observedAt:b[7],expiresAt:b[8],wire:decodeDispatchWire(b[9])};
 if(!eq(head(i.head),head(h))||i.transition.entry.ordinal!==row.ordinal||i.challenge!==row.intent_challenge||c.challenge!==row.checkpoint_challenge||c.observedAt!==i.observedAt||c.expiresAt>i.expiresAt||seen.has(i.challenge)||seen.has(c.challenge))throw Error('dispatch chain');
 retainedIntent(i,a.issuerScope);
 const expected=testRepairPreAckCheckpointIntent({intent:i,issuerScope:a.issuerScope,expectedHeadDigest:h.digest,progressFloor:'intent-retained',...c});
 if(!verifyWire(c.wire,expected,a.issuerScope,c.observedAt))throw Error('dispatch history signature');
 seen.add(i.challenge);seen.add(c.challenge);
 return {transition:i.transition,binding:row.binding};
}

// Explicit test-only retained-issuer protocol. The older exported recorder and
// ack functions remain lower-level fixtures; they are not this protocol.
function sameRetainedDispatch(dispatch,i,checkpoints){
 if(!dispatch)return false;
 const b=JSON.parse(dispatch.binding);
 return eq(b.slice(0,6),[head(i.head),transition(i.transition),i.challenge,i.observedAt,i.expiresAt,Buffer.from(i.wire).toString('base64')])&&checkpoints.some(c=>c.progressFloor==='intent-retained'&&eq(b.slice(6),[c.challenge,c.observedAt,c.expiresAt,Buffer.from(c.wire).toString('base64')]));
}
export function recordTestRepairIntentWithIndependentIssuer(a={}){
 return withTestRetainedIssuerGuard(a,'intent-retained',(_i,_c,consume)=>recordTestRepairIntentAfterReview(a,consume));
}
export function recordTestRepairSuccessorWithIndependentIssuer(a={}){
 return withTestRetainedIssuerGuard(a,'successor-retained',(i,checkpoints)=>{
  if(i.head.digest!==a.expectedHeadDigest)return blocked();
  return recordAcknowledgement(a,i,checkpoints);
 });
}
// After an ack response is lost, independently retain its exact proposed
// successor head (existing expectedTestRepairSuccessorHead) before dispatch.
// Read only: verify actual local row, actual historic ack and exact original
// dispatch intent while the current issuer checkpoint is held. No reissue.
export function reconcileTestRepairAcknowledgedIssuerHandoff(a={}){
 return withTestRetainedIssuerGuard(a,'successor-retained',(i,checkpoints)=>access(a,false,(db,obs,h,pending)=>{
  if(pending||!obs.transition||!eq(transition(obs.transition),transition(i.transition))||
   !eq(snap(obs.snapshot),snap(h.snapshot)))return blocked();
  const historical=readHistory(db,pathConfig(a).config,a,true);
  if(!historical.previous||!eq(head(historical.previous),head(i.head)))return blocked();
  const dispatched=readDispatch(db,historical.previous,a,new Set());
  if(!sameRetainedDispatch(dispatched,i,checkpoints))return blocked();
  return {status:'test-only-independent-issuer-acknowledged-handoff',head:h,issuerDigest:a.expectedIssuerDigest};
 }));
}
