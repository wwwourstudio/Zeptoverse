import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,copyFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,issueEpoch} from './epoch-receipt.mjs';
import {initializeEpochOutbox,openEpochOutbox} from './epoch-outbox.mjs';
import {epochOutboxCommitment,checkSignedOutboxWitness} from './epoch-outbox-witness.mjs';
const h=s=>createHash('sha256').update(s).digest('hex');
const keypair=()=>({ed:generateKeyPairSync('ed25519'),pq:generateKeyPairSync('ml-dsa-65')});
const payer=keypair(),witness=keypair();
function intent(k,principal,actionHash,nonce){return {domain:DOMAIN_V2,deployment:h('deployment'),audience:h('audience'),principal:h(principal),keyID:issuerID(k.ed.publicKey,k.pq.publicKey),keyEpoch:0,policyHash:h('policy:'+principal),actionHash,nonce:h(nonce),issuedAt:1000,expiresAt:5000};}
function sign(k,i){return {receipt:issueEpoch(i,k.ed.privateKey,k.pq.privateKey),context:{current:{principal:i.principal,keyEpoch:i.keyEpoch,ed:k.ed.publicKey,pq:k.pq.publicKey},expected:i,now:2000}};}
function file(t){const d=mkdtempSync(join(tmpdir(),'zv-epoch-witness-'));t.after(()=>rmSync(d,{recursive:true,force:true}));const p=join(d,'outbox.db');initializeEpochOutbox(p,8);return p;}
function add(p,nonce){const a=sign(payer,intent(payer,'payer',h('action'),nonce)),g=openEpochOutbox(p);try{const id=g.accept(a.receipt,a.context);assert.ok(id);return id;}finally{g.close();}}
function seal(p){return sign(witness,intent(witness,'independent-witness',epochOutboxCommitment(p).digest,'witness')); }
test('signed exact latest snapshot witness verifies against distinct pinned authority',t=>{const p=file(t);add(p,'one');const w=seal(p);assert.equal(epochOutboxCommitment(p).records,1);assert.equal(checkSignedOutboxWitness(p,w.receipt,w.context),true);});
test('restored old outbox rejected against independently retained latest signed witness',t=>{const p=file(t);copyFileSync(p,p+'.old');add(p,'one');const w=seal(p);copyFileSync(p+'.old',p);assert.equal(checkSignedOutboxWitness(p,w.receipt,w.context),false);});
test('changed acknowledgement state or alternate action snapshot requires new witness',t=>{const p=file(t),id=add(p,'one'),w=seal(p),g=openEpochOutbox(p);assert.equal(g.acknowledgeTest(id,h('inert-result')),true);g.close();assert.equal(checkSignedOutboxWitness(p,w.receipt,w.context),false);});
test('wrong witness authority, expired or changed exact context fail closed',t=>{const p=file(t),w=seal(p);const wrong=sign(payer,intent(payer,'payer',epochOutboxCommitment(p).digest,'witness'));assert.equal(checkSignedOutboxWitness(p,wrong.receipt,w.context),false);assert.equal(checkSignedOutboxWitness(p,w.receipt,{...w.context,now:5000}),false);assert.equal(checkSignedOutboxWitness(p,w.receipt,{...w.context,expected:{...w.context.expected,policyHash:h('other')}}),false);});
