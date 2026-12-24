import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,issueEpoch,encodeEpochWire} from './epoch-receipt.mjs';
import {initializeEpochOutbox,openEpochOutbox} from './epoch-outbox.mjs';
import {captureTransitionSnapshot,snapshotDigest} from './epoch-transition.mjs';
import {transitionApprovalIntents,verifyTransitionApprovals} from './transition-approval.mjs';
const h=x=>createHash('sha256').update(x).digest('hex'),keys=()=>({ed:generateKeyPairSync('ed25519'),pq:generateKeyPairSync('ml-dsa-65')});
const P=keys(),W=keys(),A=keys();
function scope(name,k){return {deployment:h('deploy'),audience:h(name+' audience'),policyHash:h(name+' policy'),current:{principal:h(name),keyEpoch:0,ed:k.ed.publicKey,pq:k.pq.publicKey}};}
const ps=scope('payer',P),ws=scope('witness',W),as=scope('anchor',A);
function wire(i,k){return encodeEpochWire(issueEpoch(i,k.ed.privateKey,k.pq.privateKey));}
function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'zv-approval-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const path=join(dir,'outbox.db');initializeEpochOutbox(path,12);
 const prior=captureTransitionSnapshot(path),head={sequence:1,actionHash:h('parent'),snapshotDigest:snapshotDigest(prior)};
 const intent={domain:DOMAIN_V2,deployment:ps.deployment,audience:ps.audience,principal:ps.current.principal,keyEpoch:0,keyID:issuerID(ps.current.ed,ps.current.pq),policyHash:ps.policyHash,actionHash:h('inert'),nonce:h('nonce'),issuedAt:100,expiresAt:500};
 const receipt=issueEpoch(intent,P.ed.privateKey,P.pq.privateKey),payerContext={current:ps.current,expected:intent,now:200};
 const db=openEpochOutbox(path);try{assert.ok(db.accept(receipt,payerContext));}finally{db.close();}
 const nextDigest=snapshotDigest(captureTransitionSnapshot(path));
 const args={head,prior,receiptWire:encodeEpochWire(receipt),payerContext,nextDigest,witnessScope:ws,anchorScope:as,issuedAt:201,expiresAt:400,now:202};
 const i=transitionApprovalIntents(args);
 return {...args,witnessWire:wire(i.witness,W),anchorWire:wire(i.anchor,A)};
}
test('both distinct hybrid approvals cover one exact verified append',t=>{const f=fixture(t),r=verifyTransitionApprovals(f);assert.equal(r.sequence,2);assert.equal(r.snapshotDigest,f.nextDigest);});
test('head, sequence, snapshot, payer wire and times are bound',t=>{const f=fixture(t);for(const change of [{head:{...f.head,sequence:2}},{head:{...f.head,actionHash:h('other')}},{nextDigest:h('other next')},{receiptWire:Buffer.from('bad')},{issuedAt:203},{now:400},{now:200},{payerContext:{...f.payerContext,now:199}}])assert.equal(verifyTransitionApprovals({...f,...change}),null);});
test('both signatures and roles mandatory; legacy or swapped approvals denied',t=>{const f=fixture(t);for(const change of [{anchorWire:f.witnessWire},{witnessWire:f.anchorWire},{anchorWire:Buffer.from('bad')},{witnessWire:Buffer.concat([f.witnessWire,Buffer.from(' ')])}])assert.equal(verifyTransitionApprovals({...f,...change}),null);});
test('payer, witness, anchor must be separate even if scopes claim otherwise',t=>{const f=fixture(t);assert.equal(verifyTransitionApprovals({...f,anchorScope:{...as,current:{...as.current,ed:ws.current.ed}}}),null);assert.equal(verifyTransitionApprovals({...f,witnessScope:{...ws,current:ps.current}}),null);assert.equal(verifyTransitionApprovals({...f,anchorScope:{...as,deployment:h('other')}}),null);});
