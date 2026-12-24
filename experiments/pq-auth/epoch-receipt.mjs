// Test-only v2 key epoch binding; no money, wallet, registry or deployment integration.
import {createPublicKey,sign,verify} from 'node:crypto';
import {issuerID} from './receipt.mjs';
export const DOMAIN_V2='zeptoverse.authorization.test.v2';
const fields=['domain','deployment','audience','principal','keyID','keyEpoch','policyHash','actionHash','nonce','issuedAt','expiresAt'];
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const uint=x=>Number.isSafeInteger(x)&&x>=0;
function exact(o,ks){return o!==null&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k));}
function bytes(i){
 if(!exact(i,fields)||i.domain!==DOMAIN_V2||!uint(i.keyEpoch)||!uint(i.issuedAt)||!uint(i.expiresAt)||i.expiresAt<=i.issuedAt||i.expiresAt-i.issuedAt>300000)throw Error('Invalid v2 intent');
 for(const k of ['deployment','audience','principal','keyID','policyHash','actionHash','nonce'])if(!hex(i[k]))throw Error('Invalid v2 digest');
 return Buffer.from(JSON.stringify(fields.map(k=>i[k])),'utf8');
}
function decode(s,n){if(typeof s!=='string'||s.length!==Math.ceil(n/3)*4)throw Error('Invalid signature');const b=Buffer.from(s,'base64');if(b.length!==n||b.toString('base64')!==s)throw Error('Invalid encoding');return b;}
export function issueEpoch(intent,ed,pq){
 const b=bytes(intent);
 if(ed?.type!=='private'||pq?.type!=='private'||ed.asymmetricKeyType!=='ed25519'||pq.asymmetricKeyType!=='ml-dsa-65'||intent.keyID!==issuerID(createPublicKey(ed),createPublicKey(pq)))throw Error('Wrong signing keys');
 return {intent:{...intent},ed25519:sign(null,b,ed).toString('base64'),mlDsa65:sign(null,b,pq).toString('base64')};
}
// current is independently trusted, fresh, authoritative state from an external registry;
// this module cannot establish freshness, recovery quorum, persistence or nonce consumption.
export function verifyEpoch(receipt,{current,expected,now}={}){
 try{
  if(!exact(receipt,['intent','ed25519','mlDsa65'])||!uint(now)||!exact(current,['principal','keyEpoch','ed','pq'])||!hex(current.principal)||!uint(current.keyEpoch))return false;
  const i=receipt.intent,b=bytes(i);if(!b.equals(bytes(expected)))return false;
  if(i.principal!==current.principal||i.keyEpoch!==current.keyEpoch||i.keyID!==issuerID(current.ed,current.pq)||now<i.issuedAt||now>=i.expiresAt)return false;
  return verify(null,b,current.ed,decode(receipt.ed25519,64))&&verify(null,b,current.pq,decode(receipt.mlDsa65,3309));
 }catch{return false;}
}
