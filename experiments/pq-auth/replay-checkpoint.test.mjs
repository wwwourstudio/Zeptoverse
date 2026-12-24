import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,copyFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {DOMAIN,issuerID,issue} from './receipt.mjs';
import {initializeReplay,openReplay} from './durable-replay.mjs';
import {replayCheckpoint,matchesTrustedReplayCheckpoint} from './replay-checkpoint.mjs';
const ed=generateKeyPairSync('ed25519'),pq=generateKeyPairSync('ml-dsa-65'),h=x=>createHash('sha256').update(x).digest('hex');
function file(t){const d=mkdtempSync(join(tmpdir(),'zv-checkpoint-'));t.after(()=>rmSync(d,{recursive:true,force:true}));let p=join(d,'test.db');initializeReplay(p,8);return p;}
function accept(p,nonce){const i={domain:DOMAIN,deployment:h('deployment'),audience:h('audience'),issuer:issuerID(ed.publicKey,pq.publicKey),policyHash:h('policy'),actionHash:h('action'),nonce:h(nonce),issuedAt:100,expiresAt:300};const g=openReplay(p);try{assert(g.consume(issue(i,ed.privateKey,pq.privateKey),{ed:ed.publicKey,pq:pq.publicKey,expected:i,now:200}));}finally{g.close();}}
test('fresh consistent snapshot matches independently pinned commitment',t=>{const p=file(t);accept(p,'one');const pinned=replayCheckpoint(p);assert.equal(pinned.count,1);assert.equal(matchesTrustedReplayCheckpoint(p,pinned),true);});
test('restoring an older database is rejected against retained external checkpoint',t=>{const p=file(t);copyFileSync(p,p+'.old');accept(p,'one');const pinned=replayCheckpoint(p);copyFileSync(p+'.old',p);assert.equal(matchesTrustedReplayCheckpoint(p,pinned),false);});
test('same count and clock with different nonce is rejected',t=>{const a=file(t),b=file(t);accept(a,'one');accept(b,'different');const pin=replayCheckpoint(a),alt=replayCheckpoint(b);assert.equal(pin.count,alt.count);assert.equal(pin.clock,alt.clock);assert.equal(matchesTrustedReplayCheckpoint(b,pin),false);});
test('missing malformed pinned witness and missing database fail closed',t=>{const p=file(t),pin=replayCheckpoint(p);assert.equal(matchesTrustedReplayCheckpoint(p,null),false);assert.equal(matchesTrustedReplayCheckpoint(p,{...pin,digest:'bad'}),false);assert.equal(matchesTrustedReplayCheckpoint(p+'.missing',pin),false);});
