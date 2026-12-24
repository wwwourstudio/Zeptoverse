import assert from 'node:assert/strict';import {shaderIdentity,snapshot,delta,applyDelta,packetFor,applyPacket} from './state.mjs';
const hash=shaderIdentity('generic fixture');let seed=123456;const rng=()=>{seed=(1664525*seed+1013904223)>>>0;return seed;};
let out=[];for(const count of [1,4,16,64,256]){let sender=snapshot(0,hash,Array.from({length:256},()=>rng()%65536)),receiver=sender;let full=Buffer.byteLength(JSON.stringify(sender)),diff=full,adaptive=full;
for(let seq=1;seq<=1000;seq++){let p=[...sender.params],idx=new Set();while(idx.size<count)idx.add(rng()%p.length);for(let i of idx)p[i]=rng()%65536;let next=snapshot(seq,hash,p),d=delta(sender,next);full+=Buffer.byteLength(JSON.stringify(next));diff+=Buffer.byteLength(JSON.stringify(d));let packet=packetFor(sender,next);adaptive+=Buffer.byteLength(JSON.stringify(packet));receiver=applyPacket(receiver,packet);assert.equal(receiver.digest,next.digest);sender=next;}
out.push({changedParameters:count,totalParameters:256,updates:1000,fullJsonBytes:full,deltaJsonBytes:diff,reductionPct:100*(1-diff/full),adaptiveJsonBytes:adaptive,adaptiveReductionPct:100*(1-adaptive/full)});}
console.log(JSON.stringify(out,null,2));
