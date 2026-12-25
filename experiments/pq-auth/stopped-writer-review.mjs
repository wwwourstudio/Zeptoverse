// TEST ONLY. Two independently pinned authorities attest exact stopped-fixture
// evidence; verifier does not remove locks, start writes, infer death, or
// supply an exclusive OS lock. The supervisor must actually observe its child
// terminate and bind the owned lock descriptor before issuing an attestation.
import {createHash} from 'node:crypto';
import {realpathSync,lstatSync} from 'node:fs';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,verifyEpochWire} from './epoch-receipt.mjs';
import {inspectStageRecoveryEvidence} from './stage-recovery-evidence.mjs';
const DOMAIN='zeptoverse.stopped-writer-review.test.v1';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const uint=x=>Number.isSafeInteger(x)&&x>=0;
const dec=x=>typeof x==='string'&&/^(0|[1-9][0-9]{0,24})$/.test(x);
const exact=(o,k)=>o!==null&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===k.length&&k.every(x=>Object.hasOwn(o,x));
const key=k=>k.export({type:'spki',format:'der'}).toString('base64');
function authority(s){
 if(!exact(s,['deployment','audience','policyHash','current'])||!exact(s.current,['principal','keyEpoch','ed','pq'])||![s.deployment,s.audience,s.policyHash,s.current.principal].every(hex)||!uint(s.current.keyEpoch))throw Error('Invalid review scope');
 return [s.deployment,s.audience,s.policyHash,s.current.principal,s.current.keyEpoch,issuerID(s.current.ed,s.current.pq)];
}
function fileIdentity(path){
 if(typeof path!=='string'||path!==realpathSync(path))throw Error('Exact canonical outbox path required');
 const st=lstatSync(path,{bigint:true});
 if(!st.isFile()||st.nlink!==1n)throw Error('Invalid outbox identity');
 return [String(st.dev),String(st.ino)];
}
function validObserved(x){return exact(x,['status','identity','bytes','sha256','format'])&&x.status==='review-required'&&exact(x.identity,['device','inode'])&&dec(x.identity.device)&&dec(x.identity.inode)&&uint(x.bytes)&&hex(x.sha256);}
export function stoppedWriterReviewIntents({outboxPath,archivePin,writer,supervisorScope,reviewerScope,issuedAt,expiresAt}={}){
 const s=authority(supervisorScope),r=authority(reviewerScope);
 if(s[0]!==r[0]||s[1]===r[1]||s[2]===r[2]||s[3]===r[3]||key(supervisorScope.current.ed)===key(reviewerScope.current.ed)||key(supervisorScope.current.pq)===key(reviewerScope.current.pq))throw Error('Independent reviewer required');
 if(!uint(issuedAt)||!uint(expiresAt)||expiresAt<=issuedAt||expiresAt-issuedAt>300000)throw Error('Invalid review window');
 if(!exact(writer,['fixtureId','pid','signal','lockIdentity'])||!hex(writer.fixtureId)||!uint(writer.pid)||writer.pid===0||writer.signal!=='SIGKILL'||!exact(writer.lockIdentity,['device','inode'])||!dec(writer.lockIdentity.device)||!dec(writer.lockIdentity.inode))throw Error('Expected supervised interrupted fixture');
 const file=fileIdentity(outboxPath);
 const observed=inspectStageRecoveryEvidence({outboxPath,archivePin});
 const e=observed.evidence;
 if(observed.status!=='review-required'||!validObserved(e?.lock)||e.lock.identity.device!==writer.lockIdentity.device||e.lock.identity.inode!==writer.lockIdentity.inode)throw Error('Unknown or replaced writer lock');
 if(!validObserved(e.journal)||e.journal.format!=='canonical-object-unverified'||(archivePin!==undefined&&(!validObserved(e.archive)||e.archive.format!=='canonical-object-unverified')))throw Error('Incomplete or ambiguous artifacts preserved');
 if(JSON.stringify(file)!==JSON.stringify(fileIdentity(outboxPath)))throw Error('Outbox identity changed');
 const digest=hash([DOMAIN,outboxPath,file,archivePin?[archivePin.sequence,archivePin.actionHash]:null,[writer.fixtureId,writer.pid,writer.signal,writer.lockIdentity.device,writer.lockIdentity.inode],e,s,r,issuedAt,expiresAt]);
 function make(scope,id,role){const actionHash=hash([DOMAIN,role,digest]);return {domain:DOMAIN_V2,deployment:scope.deployment,audience:scope.audience,principal:scope.current.principal,keyID:id[5],keyEpoch:scope.current.keyEpoch,policyHash:scope.policyHash,actionHash,nonce:hash([DOMAIN,'nonce',actionHash]),issuedAt,expiresAt};}
 return {digest,supervisor:make(supervisorScope,s,'supervisor'),reviewer:make(reviewerScope,r,'reviewer')};
}
export function verifyStoppedWriterReview(args={}){
 try{
  const {supervisorWire,reviewerWire,now}=args;
  if(!uint(now))return {status:'blocked'};
  const expected=stoppedWriterReviewIntents(args);
  if(!verifyEpochWire(supervisorWire,{current:args.supervisorScope.current,expected:expected.supervisor,now})||!verifyEpochWire(reviewerWire,{current:args.reviewerScope.current,expected:expected.reviewer,now}))return {status:'blocked'};
  // This is an exact authenticated review record, not permission to unlink or
  // resume. Exclusive OS ownership and cryptographic journal validation are
  // separate prerequisites. Do not call staging/execute or modify any file.
  return {status:'authenticated-review-only',digest:expected.digest};
 }catch{return {status:'blocked'};}
}
