import { createHash } from 'node:crypto';
const MAX_PARAMS=4096;
const hash=x=>createHash('sha256').update(x).digest('hex');
const isHash=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const validValue=x=>Number.isSafeInteger(x)&&x>=-2147483648&&x<=2147483647;
function validate(seq,params,shaderHash){
 if(!Number.isSafeInteger(seq)||seq<0||!isHash(shaderHash)||!Array.isArray(params)||params.length<1||params.length>MAX_PARAMS||!params.every(validValue))throw Error('Invalid state');
}
export function snapshot(seq,shaderHash,params){
 validate(seq,params,shaderHash);
 const state={seq,shaderHash,params:[...params]};
 return {...state,digest:hash(JSON.stringify(state))};
}
function verify(s){const checked=snapshot(s.seq,s.shaderHash,s.params);if(checked.digest!==s.digest)throw Error('State digest mismatch');return checked;}
export function shaderIdentity(wgsl){if(typeof wgsl!=='string'||Buffer.byteLength(wgsl)>1024*1024)throw Error('Shader manifest limit');return hash(wgsl);}
export function delta(previous,next){
 const a=verify(previous),b=verify(next);
 if(b.seq!==a.seq+1||a.shaderHash!==b.shaderHash||a.params.length!==b.params.length)throw Error('Snapshot required');
 const edits=[];for(let i=0;i<a.params.length;i++)if(a.params[i]!==b.params[i])edits.push([i,b.params[i]]);
 return {seq:b.seq,shaderHash:b.shaderHash,baseDigest:a.digest,digest:b.digest,edits};
}
export function applyDelta(previous,packet){
 const a=verify(previous);
 if(!packet||packet.seq!==a.seq+1||packet.baseDigest!==a.digest||packet.shaderHash!==a.shaderHash||
    !isHash(packet.digest)||!Array.isArray(packet.edits)||packet.edits.length>a.params.length)throw Error('Snapshot required');
 const next=[...a.params];let last=-1;
 for(const edit of packet.edits){if(!Array.isArray(edit)||edit.length!==2||!Number.isSafeInteger(edit[0])||edit[0]<=last||edit[0]>=next.length||!validValue(edit[1]))throw Error('Invalid edit');last=edit[0];next[last]=edit[1];}
 const b=snapshot(packet.seq,a.shaderHash,next);if(b.digest!==packet.digest)throw Error('State digest mismatch');
 return b;
}


// Choose the shorter wire representation, falling back to complete snapshots
// periodically to make loss recovery possible. Authentication/transport is external.
export function packetFor(previous,next,{snapshotEvery=64}={}){
 if(!Number.isSafeInteger(snapshotEvery)||snapshotEvery<1)throw Error('Invalid checkpoint cadence');
 const a=verify(previous),b=verify(next);
 if(b.seq!==a.seq+1)throw Error('Invalid sequence');
 const complete={kind:'snapshot',state:b};
 if(a.shaderHash!==b.shaderHash||a.params.length!==b.params.length||b.seq%snapshotEvery===0)return complete;
 const incremental={kind:'delta',state:delta(a,b)};
 return Buffer.byteLength(JSON.stringify(incremental))<Buffer.byteLength(JSON.stringify(complete))?incremental:complete;
}
export function applyPacket(previous,packet){
 const a=verify(previous);
 if(packet?.kind==='delta')return applyDelta(a,packet.state);
 if(packet?.kind==='snapshot'){
   const b=verify(packet.state);if(b.seq<=a.seq)throw Error('Stale snapshot');
   // Callers must independently authorize shader manifests and authenticate senders.
   return b;
 }
 throw Error('Invalid packet');
}
