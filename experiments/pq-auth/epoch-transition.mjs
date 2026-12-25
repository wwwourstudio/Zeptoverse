// TEST ONLY: independent deterministic verification of one authorized append.
// Never signs a witness, changes databases, executes payments or repairs a mismatch.
import {DatabaseSync} from 'node:sqlite';
import {statSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {verifyEpochWire} from './epoch-receipt.mjs';
import {CHECKPOINT_DOMAIN} from './epoch-outbox-witness.mjs';
const MAX=4096;
const hex=x=>typeof x==='string'&&x.length===64&&/^[a-f0-9]{64}$/.test(x);
const uint=(x,min=0,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(x)&&x>=min&&x<=max;
const exact=(o,k)=>o!==null&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===k.length&&k.every(x=>Object.hasOwn(o,x));
const cmp=(a,b)=>a<b?-1:a>b?1:0;
const keySort=(a,b)=>cmp(a[0],b[0])||cmp(a[1],b[1]);
const rowSort=(a,b)=>cmp(a[0],b[0]);
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
export function snapshotDigest(s){
 if(!exact(s,['version','cap','clock','keys','rows'])||s.version!==1||!uint(s.cap,1,MAX)||!uint(s.clock,-1)||!Array.isArray(s.rows)||!Array.isArray(s.keys)||s.rows.length>s.cap||s.keys.length>s.rows.length)throw Error('Invalid snapshot');
 const h=createHash('sha256'),add=x=>h.update(JSON.stringify(x)+'\n'),keys=new Map(),nonces=new Set(),used=new Set();
 add([CHECKPOINT_DOMAIN,s.version,s.cap,s.clock,s.keys.length,s.rows.length]);
 for(let i=0;i<s.keys.length;i++){const k=s.keys[i];if(!Array.isArray(k)||k.length!==4||![k[0],k[1],k[3]].every(hex)||!uint(k[2])||(i&&keySort(s.keys[i-1],k)>=0))throw Error('Invalid or duplicate key');keys.set(k[0]+k[1],k);add(['key',...k]);}
 for(let i=0;i<s.rows.length;i++){const r=s.rows[i];if(!Array.isArray(r)||r.length!==11||![r[0],r[1],r[2],r[3],r[4],r[6],r[7],r[8]].every(hex)||!uint(r[5])||!uint(r[9],0,s.clock)||(r[10]!==null&&!hex(r[10]))||(i&&rowSort(s.rows[i-1],r)>=0))throw Error('Invalid or duplicate row');
 const k=keys.get(r[1]+r[2]),nonce=r[1]+r[2]+r[3]+r[4];if(!k||k[2]<r[5]||(k[2]===r[5]&&k[3]!==r[6])||nonces.has(nonce))throw Error('Invalid epoch or replay');used.add(r[1]+r[2]);nonces.add(nonce);add(['intent',...r]);}
 if(used.size!==keys.size||(s.rows.length===0&&s.clock!==-1))throw Error('Unreferenced key or invalid empty clock');
 return h.digest('hex');
}
export function captureTransitionSnapshot(path){
 if(!statSync(path).isFile())throw Error('Existing database required');
 const db=new DatabaseSync(path,{readOnly:true});
 try{db.exec('PRAGMA query_only=ON; BEGIN');const s=db.prepare('SELECT version,cap,clock FROM settings WHERE id=1').get();
 if(!s||!uint(s.cap,1,MAX))throw Error('Transition proof exceeds snapshot cap');
 const n=db.prepare('SELECT COUNT(*) AS n FROM outbox').get().n,k=db.prepare('SELECT COUNT(*) AS n FROM latest_keys').get().n;
 if(!uint(n,0,s.cap)||!uint(k,0,n))throw Error('Snapshot bounds exceeded');
 const keys=db.prepare('SELECT deployment,principal,epoch,key_id FROM latest_keys ORDER BY deployment,principal').all().map(r=>[r.deployment,r.principal,r.epoch,r.key_id]);
 const rows=db.prepare('SELECT id,deployment,principal,audience,nonce,epoch,key_id,policy_hash,action_hash,accepted_at,result_hash FROM outbox ORDER BY id').all().map(r=>[r.id,r.deployment,r.principal,r.audience,r.nonce,r.epoch,r.key_id,r.policy_hash,r.action_hash,r.accepted_at,r.result_hash]);
 const snapshot={version:s.version,cap:s.cap,clock:s.clock,keys,rows};snapshotDigest(snapshot);db.exec('COMMIT');return snapshot;
 }finally{db.close();}
}
/** The independent verifier must supply its trusted prior digest and current payer
 * context (from an authenticated registry, not from client or receipt). Canonical
 * wire is validated first. Returns null rather than signing an invalid transition. */
export function planAppendTransition({prior,trustedPriorDigest,receiptWire,context}={}){
 try{
  if(!hex(trustedPriorDigest)||!(receiptWire instanceof Uint8Array)||receiptWire.byteLength===0||receiptWire.byteLength>8192||!uint(context?.now))return null;
  const wire=Buffer.from(receiptWire);
  if(snapshotDigest(prior)!==trustedPriorDigest||!verifyEpochWire(wire,context))return null;
  const i=JSON.parse(wire.toString('utf8')).intent;
  if(prior.rows.length>=prior.cap||context.now<prior.clock)return null;
  const key=prior.keys.find(k=>k[0]===i.deployment&&k[1]===i.principal);
  if(key&&(i.keyEpoch<key[2]||(i.keyEpoch===key[2]&&i.keyID!==key[3]))||prior.rows.some(r=>r[1]===i.deployment&&r[2]===i.principal&&r[3]===i.audience&&r[4]===i.nonce))return null;
  const id=hash(['zeptoverse.outbox.test.v1',i.deployment,i.principal,i.audience,i.nonce,i.keyEpoch,i.keyID,i.policyHash,i.actionHash,i.issuedAt,i.expiresAt]);
  const next={version:1,cap:prior.cap,clock:context.now,keys:[...prior.keys.filter(k=>k[0]!==i.deployment||k[1]!==i.principal),[i.deployment,i.principal,i.keyEpoch,i.keyID]].sort(keySort),rows:[...prior.rows,[id,i.deployment,i.principal,i.audience,i.nonce,i.keyEpoch,i.keyID,i.policyHash,i.actionHash,context.now,null]].sort(rowSort)};
  return {id,priorDigest:trustedPriorDigest,nextDigest:snapshotDigest(next),receiptSha256:createHash('sha256').update(wire).digest('hex')};
 }catch{return null;}
}

/** Verify a supplied exact successor digest. Planning cannot substitute a signed
 * approval or authorize any action. */
export function verifyAppendTransition(args={}){
 if(!hex(args?.nextDigest))return null;
 const planned=planAppendTransition(args);
 return planned?.nextDigest===args.nextDigest?planned:null;
}
