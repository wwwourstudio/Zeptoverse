// TEST ONLY: independently signed retained-pin and observed-time attestation
// for a single expected review challenge. This is a checked read-only record,
// not a clock service, one-use repair authorization, or permission to mutate.
import {createHash} from 'node:crypto';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,verifyEpochWire} from './epoch-receipt.mjs';
const DOMAIN='zeptoverse.external-pin-review.test.v1';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const uint=x=>Number.isSafeInteger(x)&&x>=0;
const exact=(o,ks)=>o!==null&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k));
function pin(p){if(!exact(p,['sequence','actionHash','snapshotDigest'])||!uint(p.sequence)||!hex(p.actionHash)||!hex(p.snapshotDigest))throw Error('Invalid pin');return [p.sequence,p.actionHash,p.snapshotDigest];}
export function externalPinReviewIntent({reviewDigest,retainedPin,targetPin,roles,challenge,scope,observedAt,expiresAt}={}){
 if(!hex(reviewDigest)||!hex(challenge)||!uint(observedAt)||!uint(expiresAt)||expiresAt<=observedAt||expiresAt-observedAt>300000||
   !Array.isArray(roles)||roles.length!==2||roles.some(r=>r!=='prior'&&r!=='target')||
   !exact(scope,['deployment','audience','policyHash','current'])||!exact(scope.current,['principal','keyEpoch','ed','pq'])||
   ![scope.deployment,scope.audience,scope.policyHash,scope.current.principal].every(hex)||!uint(scope.current.keyEpoch))throw Error('Invalid fixture attestation');
 const R=pin(retainedPin),T=pin(targetPin);
 if(R[0]===Number.MAX_SAFE_INTEGER||T[0]!==R[0]+1)throw Error('Invalid successor');
 const keyID=issuerID(scope.current.ed,scope.current.pq);
 const actionHash=hash([DOMAIN,reviewDigest,R,T,roles,challenge,observedAt,expiresAt,scope.deployment,scope.audience,scope.policyHash,scope.current.principal,scope.current.keyEpoch,keyID]);
 return {domain:DOMAIN_V2,deployment:scope.deployment,audience:scope.audience,principal:scope.current.principal,keyID,keyEpoch:scope.current.keyEpoch,policyHash:scope.policyHash,actionHash,nonce:hash([DOMAIN,'challenge',challenge,actionHash]),issuedAt:observedAt,expiresAt};
}
export function verifyExternalPinReview(args={}){
 try{
  // Caller supplies independently obtained now and challenge; demand exact
  // time agreement with signed observation. This does not establish a real
  // external clock or remember spent challenges.
  if(!uint(args.now)||args.observedAt!==args.now)return false;
  const expected=externalPinReviewIntent(args);
  return verifyEpochWire(args.wire,{current:args.scope.current,expected,now:args.now});
 }catch{return false;}
}
