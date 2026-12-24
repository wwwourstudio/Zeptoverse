// TEST ONLY: both independent authorities must approve the exact verified append.
// The caller supplies trusted current contexts and an independently retained head.
// This pure verifier never advances storage, signs, or executes money movement.
import {createHash} from 'node:crypto';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,verifyEpochWire} from './epoch-receipt.mjs';
import {verifyAppendTransition} from './epoch-transition.mjs';
const DOMAIN='zeptoverse.transition-approval.test.v1';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const uint=x=>Number.isSafeInteger(x)&&x>=0;
const exact=(o,k)=>o!==null&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===k.length&&k.every(x=>Object.hasOwn(o,x));
function identity(s){
 if(!exact(s,['deployment','audience','policyHash','current'])||!exact(s.current,['principal','keyEpoch','ed','pq'])||![s.deployment,s.audience,s.policyHash,s.current.principal].every(hex)||!uint(s.current.keyEpoch))throw Error('Invalid authority scope');
 const k=s.current;return [s.deployment,s.audience,s.policyHash,k.principal,k.keyEpoch,issuerID(k.ed,k.pq)];
}
function separate(a,b){
 return a.principal!==b.principal&&!a.ed.export({type:'spki',format:'der'}).equals(b.ed.export({type:'spki',format:'der'}))&&!a.pq.export({type:'spki',format:'der'}).equals(b.pq.export({type:'spki',format:'der'}));
}
// No proof object supplied by a client is trusted: recompute from exact signed payer
// wire and the authenticated previous head before deriving any approval intent.
export function transitionApprovalIntents({head,prior,receiptWire,payerContext,nextDigest,witnessScope,anchorScope,issuedAt,expiresAt}={}){
 if(!exact(head,['sequence','actionHash','snapshotDigest'])||!uint(head.sequence)||head.sequence===Number.MAX_SAFE_INTEGER||![head.actionHash,head.snapshotDigest,nextDigest].every(hex)||!uint(issuedAt)||!uint(expiresAt)||expiresAt<=issuedAt||expiresAt-issuedAt>300000)throw Error('Invalid retained head or window');
 const w=identity(witnessScope),a=identity(anchorScope),p=payerContext?.current;
 if(w[0]!==a[0]||payerContext?.expected?.deployment!==w[0]||w[1]===a[1]||w[2]===a[2]||!separate(witnessScope.current,anchorScope.current)||!separate(witnessScope.current,p)||!separate(anchorScope.current,p))throw Error('Authority separation required');
 const proof=verifyAppendTransition({prior,trustedPriorDigest:head.snapshotDigest,receiptWire,context:payerContext,nextDigest});
 if(!proof||!uint(payerContext.now)||issuedAt<payerContext.now)throw Error('Invalid append');
 const sequence=head.sequence+1;
 const transitionHash=hash([DOMAIN,'append',w,a,sequence,head.actionHash,proof.priorDigest,proof.nextDigest,proof.receiptSha256,proof.id,payerContext.now,issuedAt,expiresAt]);
 function make(s,id,role){
  const actionHash=hash([DOMAIN,role,transitionHash]);
  return {domain:DOMAIN_V2,deployment:s.deployment,audience:s.audience,principal:s.current.principal,keyID:id[5],keyEpoch:s.current.keyEpoch,policyHash:s.policyHash,actionHash,nonce:hash([DOMAIN,'nonce',actionHash]),issuedAt,expiresAt};
 }
 return {transitionHash,sequence,proof,witness:make(witnessScope,w,'witness'),anchor:make(anchorScope,a,'anchor')};
}
export function verifyTransitionApprovals(args={}){
 try{
  const {witnessWire,anchorWire,now}=args;if(!uint(now))return null;
  const expected=transitionApprovalIntents(args);
  if(!verifyEpochWire(witnessWire,{current:args.witnessScope.current,expected:expected.witness,now})||!verifyEpochWire(anchorWire,{current:args.anchorScope.current,expected:expected.anchor,now}))return null;
  return {sequence:expected.sequence,actionHash:expected.transitionHash,snapshotDigest:expected.proof.nextDigest,id:expected.proof.id};
 }catch{return null;}
}
