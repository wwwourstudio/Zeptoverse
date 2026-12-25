// TEST ONLY: read-only review guard against concurrent ordinary SQLite writers.
// Linux cooperative flock remains the outer domain. This is NOT permission to
// mutate, recover, or remove files; unsupported or ambiguous sidecars block.
import {DatabaseSync} from 'node:sqlite';
import {lstatSync,realpathSync} from 'node:fs';
const blocked=()=>({status:'blocked'});
function identity(p){
 if(typeof p!=='string'||realpathSync(p)!==p)throw Error('Canonical existing path required');
 const s=lstatSync(p,{bigint:true});
 if(!s.isFile()||s.nlink!==1n)throw Error('Single link regular file required');
 return s.dev+':'+s.ino;
}
function noSidecars(p){
 for(const suffix of ['-journal','-wal','-shm']){
  try{lstatSync(p+suffix);return false;}catch(e){if(e.code!=='ENOENT')return false;}
 }
 return true;
}
// Reserve the SQLite writer slot on each of the three existing DELETE-mode
// databases without changing application rows. Separate readers remain
// possible while BEGIN IMMEDIATE holds RESERVED locks. Never run recovery on
// ambiguous pre-existing journals or WAL; no cross-file atomic commit claimed.
export function withReviewWriterExclusion(paths,readReview){
 const opened=[];
 try{
  if(process.platform!=='linux'||!Array.isArray(paths)||paths.length!==3||typeof readReview!=='function')return blocked();
  const ordered=[...paths].sort(),ids=ordered.map(identity);
  if(new Set(ordered).size!==3||new Set(ids).size!==3)return blocked();
  const intact=()=>ordered.every((p,i)=>identity(p)===ids[i]&&noSidecars(p));
  if(!intact())return blocked();
  for(const p of ordered){
   // Guard existing canonical file only. Check before opening to avoid
   // intentional hot-journal recovery. Hostile path/sidecar race still out of scope.
   if(!intact())return blocked();
   const db=new DatabaseSync(p);const item={db,begun:false};opened.push(item);
   db.exec('PRAGMA busy_timeout=0');
   if(db.prepare('PRAGMA journal_mode').get()?.journal_mode!=='delete'||!intact())return blocked();
   db.exec('BEGIN IMMEDIATE');item.begun=true;
   if(!intact())return blocked();
  }
  const result=readReview();
  if(!intact()||!result||typeof result!=='object'||typeof result.then==='function')return blocked();
  return result;
 }catch{return blocked();}
 finally{
  for(const {db,begun} of opened.reverse()){
   try{if(begun)db.exec('ROLLBACK');}finally{db.close();}
  }
 }
}
