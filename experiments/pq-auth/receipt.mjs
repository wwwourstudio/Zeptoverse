// TEST ONLY. No ledger, wallet, payment, or production deployment integration.
import { createHash, sign, verify } from 'node:crypto';
export const DOMAIN='zeptoverse.authorization.test.v1';
const FIELDS=['domain','deployment','audience','issuer','policyHash','actionHash','nonce','issuedAt','expiresAt'];
const HEX=/^[0-9a-f]{64}$/;
const MAX_TTL=300_000;
const validHex=x=>typeof x==='string'&&HEX.test(x);
function exactKeys(x,fields){return x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===fields.length&&fields.every(k=>Object.hasOwn(x,k))}
export function fingerprint(key){
 return createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');
}
function keyType(key,t,kind){return key?.type===kind&&key.asymmetricKeyType===t}
export function issuerID(ed,pq){
 if(!keyType(ed,'ed25519','public')||!keyType(pq,'ml-dsa-65','public'))throw new Error('Wrong key types');
 return createHash('sha256').update('zeptoverse.hybrid-key.test.v1\0').update(Buffer.from(fingerprint(ed),'hex')).update(Buffer.from(fingerprint(pq),'hex')).digest('hex');
}
export function canonical(intent){
 if(!exactKeys(intent,FIELDS)||intent.domain!==DOMAIN)throw new Error('Invalid intent schema');
 for(const k of ['deployment','audience','issuer','policyHash','actionHash','nonce'])if(!validHex(intent[k]))throw new Error('Invalid intent field');
 if(!Number.isSafeInteger(intent.issuedAt)||!Number.isSafeInteger(intent.expiresAt)||intent.issuedAt<0||
    intent.expiresAt<=intent.issuedAt||intent.expiresAt-intent.issuedAt>MAX_TTL)throw new Error('Invalid expiry');
 return Buffer.from(JSON.stringify(FIELDS.map(k=>intent[k])),'utf8');
}
function decode(s,n){
 if(typeof s!=='string'||s.length!==Math.ceil(n/3)*4)throw Error('Invalid signature length');
 const b=Buffer.from(s,'base64');if(b.length!==n||b.toString('base64')!==s)throw Error('Noncanonical signature');
 return b;
}
export function issue(intent,ed,pq){
 if(!keyType(ed,'ed25519','private')||!keyType(pq,'ml-dsa-65','private'))throw Error('Wrong key types');
 const bytes=canonical(intent);
 return {intent:{...intent},ed25519:sign(null,bytes,ed).toString('base64'),mlDsa65:sign(null,bytes,pq).toString('base64')};
}
// expected is an independently supplied exact context, not receipt-derived.
export function verifyReceipt(receipt,{ed,pq,expected,now}){
 try{
  if(!exactKeys(receipt,['intent','ed25519','mlDsa65'])||!Number.isSafeInteger(now))return false;
  const bytes=canonical(receipt.intent),pinned=canonical(expected);
  if(!bytes.equals(pinned)||receipt.intent.issuer!==issuerID(ed,pq)||now<receipt.intent.issuedAt||now>=receipt.intent.expiresAt)return false;
  return verify(null,bytes,ed,decode(receipt.ed25519,64))&&verify(null,bytes,pq,decode(receipt.mlDsa65,3309));
 }catch{return false}
}
// Prototype in-memory replay gate for local simulation; not durable or distributed.
export function createReplayGate(max=4096){
 if(!Number.isSafeInteger(max)||max<1)throw Error('Invalid cap');
 const seen=new Map();
 let last=-1;
 return (receipt,context)=>{
  if(!Number.isSafeInteger(context?.now)||context.now<last)return false;
  last=context.now;
  if(!verifyReceipt(receipt,context))return false;
  const i=receipt.intent,k=[i.deployment,i.issuer,i.audience,i.nonce].join(':');
  for(const [id,expiry] of seen)if(expiry<=context.now)seen.delete(id);
  if(seen.has(k)||seen.size>=max)return false;
  seen.set(k,i.expiresAt);return true;
 };
}
