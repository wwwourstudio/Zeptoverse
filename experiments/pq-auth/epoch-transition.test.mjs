import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,issueEpoch,encodeEpochWire} from './epoch-receipt.mjs';
import {initializeEpochOutbox,openEpochOutbox} from './epoch-outbox.mjs';
import {epochOutboxCommitment} from './epoch-outbox-witness.mjs';
import {snapshotDigest,captureTransitionSnapshot,verifyAppendTransition} from './epoch-transition.mjs';
const h=x=>createHash('sha256').update(x).digest('hex');
const K=[0,1].map(()=>({ed:generateKeyPairSync('ed25519'),pq:generateKeyPairSync('ml-dsa-65')}));
function auth(nonce,now=200,epoch=0){const k=K[epoch],current={principal:h('payer'),keyEpoch:epoch,ed:k.ed.publicKey,pq:k.pq.publicKey};const i={domain:DOMAIN_V2,deployment:h('deployment'),audience:h('audience'),principal:current.principal,keyEpoch:epoch,keyID:issuerID(current.ed,current.pq),policyHash:h('policy'),actionHash:h('test action'),nonce:h(nonce),issuedAt:100,expiresAt:500};const receipt=issueEpoch(i,k.ed.privateKey,k.pq.privateKey);return {receipt,receiptWire:encodeEpochWire(receipt),context:{current,expected:i,now}};}
function fixture(t,cap=9){const dir=mkdtempSync(join(tmpdir(),'zv-transition-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));let path=join(dir,'outbox.db');initializeEpochOutbox(path,cap);return path;}
function append(path,a){const prior=captureTransitionSnapshot(path),trustedPriorDigest=epochOutboxCommitment(path).digest;assert.equal(snapshotDigest(prior),trustedPriorDigest);const db=openEpochOutbox(path);let id;try{id=db.accept(a.receipt,a.context)}finally{db.close()}assert.ok(id);const nextDigest=epochOutboxCommitment(path).digest;return {prior,trustedPriorDigest,nextDigest,receiptWire:a.receiptWire,context:a.context,id};}
test('empty and two successive append proofs match actual SQLite state',t=>{const p=fixture(t);for(const a of [auth('one'),auth('two',201,1)]){const v=append(p,a),proof=verifyAppendTransition(v);assert.equal(proof.id,v.id);assert.equal(proof.nextDigest,v.nextDigest);assert.equal(snapshotDigest(captureTransitionSnapshot(p)),v.nextDigest);}});
test('tampered, unrelated, expired or noncanonical signed data fails',t=>{const p=fixture(t),v=append(p,auth('one'));for(const bad of [{trustedPriorDigest:h('wrong')},{nextDigest:h('wrong')},{receiptWire:auth('other').receiptWire},{receiptWire:Buffer.concat([v.receiptWire,Buffer.from(' ')])},{context:{...v.context,now:501}}])assert.equal(verifyAppendTransition({...v,...bad}),null);});
test('cannot smuggle a deletion, arbitrary ack or unrelated append into signed next digest',t=>{const p=fixture(t);append(p,auth('one'));const v=append(p,auth('two',201)),next=captureTransitionSnapshot(p);const ack=structuredClone(next);ack.rows[0][10]=h('forged result');const deletion=structuredClone(next);deletion.rows.pop();const mutate=structuredClone(next);mutate.rows[0][8]=h('changed action');for(const s of [ack,deletion,mutate])assert.equal(verifyAppendTransition({...v,nextDigest:snapshotDigest(s)}),null);});
test('nonce reuse and key rollback are rejected even if proposed digest valid',t=>{const p=fixture(t),v=append(p,auth('one',200,1)),prior=captureTransitionSnapshot(p);for(const a of [auth('one',201,1),auth('new',201,0),auth('new',199,1)])assert.equal(verifyAppendTransition({prior,trustedPriorDigest:v.nextDigest,nextDigest:v.nextDigest,receiptWire:a.receiptWire,context:a.context}),null);});
test('snapshot cap, key uniqueness and replay record validation fail closed',t=>{const p=fixture(t,1);const v=append(p,auth('one')),prior=captureTransitionSnapshot(p),a=auth('two',201);assert.equal(verifyAppendTransition({prior,trustedPriorDigest:v.nextDigest,nextDigest:v.nextDigest,receiptWire:a.receiptWire,context:a.context}),null);assert.throws(()=>snapshotDigest({...prior,cap:4097}));assert.throws(()=>snapshotDigest({...prior,keys:[...prior.keys,...prior.keys]}));assert.throws(()=>snapshotDigest({...prior,cap:2,rows:[...prior.rows,...prior.rows]}));});
