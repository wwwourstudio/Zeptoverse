// Test-only public interoperability fixtures. Never retain or expose private keys.
import {generateKeyPairSync,createHash} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {DOMAIN,issuerID,issue} from './receipt.mjs';
import {DOMAIN_V2,issueEpoch} from './epoch-receipt.mjs';
const kp=()=>({ed:generateKeyPairSync('ed25519'),pq:generateKeyPairSync('ml-dsa-65')});
const old=kp(),fresh=kp();
const h=s=>createHash('sha256').update(s).digest('hex'),enc=k=>k.export({type:'spki',format:'der'}).toString('base64');
const base={domain:DOMAIN_V2,deployment:h('fixture deployment'),audience:h('fixture audience'),principal:h('fixture principal'),keyID:issuerID(old.ed.publicKey,old.pq.publicKey),keyEpoch:0,policyHash:h('policy'),actionHash:h('inert action'),nonce:h('stable nonce'),issuedAt:1000,expiresAt:61000};
const next={...base,keyEpoch:1,keyID:issuerID(fresh.ed.publicKey,fresh.pq.publicKey)},distinct={...next,nonce:h('distinct nonce')};
const stale={...base,keyEpoch:1},alien={...base,principal:h('another principal')};
const safe={...next,keyEpoch:Number.MAX_SAFE_INTEGER,issuedAt:Number.MAX_SAFE_INTEGER-100,expiresAt:Number.MAX_SAFE_INTEGER};
const legacy={domain:DOMAIN,deployment:base.deployment,audience:base.audience,issuer:base.keyID,policyHash:base.policyHash,actionHash:base.actionHash,nonce:base.nonce,issuedAt:base.issuedAt,expiresAt:base.expiresAt};
const receipts={old:issueEpoch(base,old.ed.privateKey,old.pq.privateKey),rotated:issueEpoch(next,fresh.ed.privateKey,fresh.pq.privateKey),distinct:issueEpoch(distinct,fresh.ed.privateKey,fresh.pq.privateKey),stale:issueEpoch(stale,old.ed.privateKey,old.pq.privateKey),alien:issueEpoch(alien,old.ed.privateKey,old.pq.privateKey),safe:issueEpoch(safe,fresh.ed.privateKey,fresh.pq.privateKey),legacy:issue(legacy,old.ed.privateKey,old.pq.privateKey)};
const publicKeys={ed0:enc(old.ed.publicKey),pq0:enc(old.pq.publicKey),ed1:enc(fresh.ed.publicKey),pq1:enc(fresh.pq.publicKey)};
const registries={
 old:{principal:base.principal,keyEpoch:0,ed:'ed0',pq:'pq0'},
 rotated:{principal:base.principal,keyEpoch:1,ed:'ed1',pq:'pq1'},
 safe:{principal:base.principal,keyEpoch:Number.MAX_SAFE_INTEGER,ed:'ed1',pq:'pq1'},
};
const cases=[
 {name:'valid old',pass:true},
 {name:'valid on issuance',now:1000,pass:true},
 {name:'expired at exclusive bound',now:61000,pass:false},
 {name:'before issuance',now:999,pass:false},
 {name:'old key retired despite unexpired receipt',registry:'rotated',pass:false},
 {name:'rotated key valid',receipt:'rotated',expected:'rotated',registry:'rotated',pass:true},
 {name:'rotated distinct nonce valid',receipt:'distinct',expected:'distinct',registry:'rotated',pass:true},
 {name:'old key signs new epoch but registry denies',receipt:'stale',expected:'stale',registry:'rotated',pass:false},
 {name:'different principal with valid old-key signature',receipt:'alien',expected:'alien',pass:false},
 {name:'safe integer epoch and time edge',receipt:'safe',expected:'safe',registry:'safe',now:Number.MAX_SAFE_INTEGER-1,pass:true},
 {name:'wrong independent audience',expectedPatch:{audience:h('wrong')},pass:false},
 {name:'changed action even if expectation changed',intentPatch:{actionHash:h('wrong')},expectedPatch:{actionHash:h('wrong')},pass:false},
 {name:'changed epoch',intentPatch:{keyEpoch:1},expectedPatch:{keyEpoch:1},pass:false},
 {name:'changed key fingerprint',intentPatch:{keyID:h('wrong')},expectedPatch:{keyID:h('wrong')},pass:false},
 {name:'negative epoch',intentPatch:{keyEpoch:-1},expectedPatch:{keyEpoch:-1},pass:false},
 {name:'fractional epoch',intentPatch:{keyEpoch:0.5},expectedPatch:{keyEpoch:0.5},pass:false},
 {name:'boolean epoch',intentPatch:{keyEpoch:false},expectedPatch:{keyEpoch:false},pass:false},
 {name:'unsigned extra intent field',intentPatch:{extra:1},expectedPatch:{extra:1},pass:false},
 {name:'unsigned extra receipt field',receiptPatch:{extra:1},pass:false},
 {name:'extra current context field',registryPatch:{extra:1},pass:false},
 {name:'wrong independent ML-DSA key',registryPatch:{pq:'pq1'},pass:false},
 {name:'wrong independent Ed25519 key',registryPatch:{ed:'ed1'},pass:false},
 {name:'wrong key algorithm',registryPatch:{ed:'pq0'},pass:false},
 {name:'missing ML-DSA signature',deleteSignature:'mlDsa65',pass:false},
 {name:'missing Ed25519 signature',deleteSignature:'ed25519',pass:false},
 {name:'altered Ed25519 signature',flipSignature:'ed25519',pass:false},
 {name:'altered ML-DSA signature',flipSignature:'mlDsa65',pass:false},
 {name:'noncanonical base64',suffixSignature:'mlDsa65',pass:false},
 {name:'legacy v1 downgrade',receipt:'legacy',expected:'legacy',pass:false},
 {name:'wrong deployment',expectedPatch:{deployment:h('other')},pass:false},
 {name:'wrong policy',expectedPatch:{policyHash:h('other')},pass:false},
 {name:'unsafe now',now:Number.MAX_SAFE_INTEGER+1,pass:false},
];
const fixture={version:2,publicKeys,registries,receipts,expected:{old:base,rotated:next,distinct,stale,alien,safe,legacy},now:2000,cases,replay:[
 {receipt:'old',expected:'old',registry:'old',pass:true},
 {receipt:'old',expected:'old',registry:'old',pass:false},
 {receipt:'rotated',expected:'rotated',registry:'rotated',pass:false},
 {receipt:'distinct',expected:'distinct',registry:'rotated',pass:true},
 {receipt:'old',expected:'old',registry:'rotated',pass:false},
]};
writeFileSync(process.argv[2]||'epoch-vectors.json',JSON.stringify(fixture,null,2)+'\n',{flag:'wx'});
