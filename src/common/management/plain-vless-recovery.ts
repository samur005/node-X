import { createHash } from 'node:crypto';
import { HashedSet } from '@remnawave/hashed-set';

const MAX_BYTES=16*1024*1024,MAX_USERS=50_000,MAX_INBOUNDS=128;
const HEX32=/^[0-9a-f]{32}$/,HEX64=/^[0-9a-f]{64}$/;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DECIMAL=/^[1-9][0-9]{0,18}$/;
const TAG=/^[^\x00-\x1f\x7f]{1,256}$/;
function refuse():never{throw new Error('PLAIN_VLESS_RECOVERY_REFUSED');}
function obj(value:unknown):Record<string,unknown>{if(!value||typeof value!=='object'||Array.isArray(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return refuse();return value as Record<string,unknown>;}
function str(value:unknown,regex:RegExp):string{if(typeof value!=='string'||!regex.test(value))return refuse();return value;}
function exactKeys(v:Record<string,unknown>,required:string[],optional:string[]=[]):void{const k=Object.keys(v);if(required.some(x=>!Object.prototype.hasOwnProperty.call(v,x))||k.some(x=>!required.includes(x)&&!optional.includes(x)))refuse();}
function flow(value:unknown):string{if(value!==''&&value!=='xtls-rprx-vision')return refuse();return value;}
export function jsonWire(value:unknown):unknown {const raw=JSON.stringify(value);if(!raw||Buffer.byteLength(raw)>MAX_BYTES)return refuse();return JSON.parse(raw);}
// Wire-level canonicalizer, rejects non-JSON, preserves array order and exact
// all object properties; deterministic on panel and Node. Never log material.
export function canonicalJson(value:unknown):string{
 let count=0;
 function walk(v:unknown,depth:number):string{
  if(depth>64||++count>2_000_000)return refuse();
  if(v===null||typeof v==='string'||typeof v==='boolean')return JSON.stringify(v);
  if(typeof v==='number'){if(!Number.isFinite(v))return refuse();return JSON.stringify(v);}
  if(Array.isArray(v)){for(let i=0;i<v.length;i++)if(!Object.prototype.hasOwnProperty.call(v,i))refuse();return '['+v.map(x=>walk(x,depth+1)).join(',')+']';}
  const o=obj(v);return '{'+Object.keys(o).sort().map(k=>JSON.stringify(k)+':'+walk(o[k],depth+1)).join(',')+'}';
 }
 const result=walk(value,0);if(Buffer.byteLength(result)>MAX_BYTES)return refuse();return result;
}
export const digest=(value:unknown):string=>createHash('sha256').update(canonicalJson(value)).digest('hex');
// A DB revision cannot attest contents of files/downloaded core/assets/scripts.
// This first receipt supports only inline/plain config, not external references.
export function assertNoExternalReferences(value:unknown):void {
 let count=0;
 function visit(v:unknown,depth:number):void{
  if(depth>64||++count>2_000_000)refuse();
  if(typeof v==='string'){if(/^ext:/i.test(v))refuse();return;}
  if(v===null||typeof v==='boolean'||typeof v==='number')return;
  if(Array.isArray(v)){for(const item of v)visit(item,depth+1);return;}
  for(const [k,item] of Object.entries(obj(v))){if(['certificateFile','keyFile','geodata','assets','script'].includes(k))refuse();visit(item,depth+1);}
 }
 visit(value,0);
}
export interface ExpectedVlessUser { username:string; id:string; flow:string; level:0 }
export interface ExpectedVlessInbound { tag:string; users:ExpectedVlessUser[] }
export interface PlainRecoveryChallenge {version:1;operationId:string;nonce:string;generation:string;nodeUuid:string;requestDigest:string}
export interface PlainAppliedReceipt extends PlainRecoveryChallenge {effectiveConfigDigest:string;usersDigest:string;coreVersion:'26.11.9';nodeVersion:string;nodeIncarnation:string;pid:number;startTicks:string;servedReads:number}
export function expectedVlessUsers(body:unknown):ExpectedVlessInbound[]{
 const root=obj(body);exactKeys(root,['xrayConfig','internals']);const cfg=obj(root.xrayConfig),internals=obj(root.internals);
 exactKeys(internals,['metadata','integrations','forceRestart','hashes']);if(internals.forceRestart!==true||Object.keys(obj(internals.integrations)).length!==0)refuse();
 const meta=obj(internals.metadata);exactKeys(meta,['uuid','name','countryCode','id','tags']);str(meta.uuid,UUID);str(meta.name,TAG);str(meta.countryCode,/^[A-Z]{2}$/);if(!Number.isSafeInteger(meta.id)||Number(meta.id)<1||!Array.isArray(meta.tags)||meta.tags.some(x=>typeof x!=='string'))refuse();
 assertNoExternalReferences(cfg);if(!Array.isArray(cfg.inbounds)||cfg.inbounds.length<1||cfg.inbounds.length>MAX_INBOUNDS)refuse();
 const tags=new Set<string>(),result:ExpectedVlessInbound[]=[];let total=0;
 for(const val of cfg.inbounds){const inbound=obj(val);if(inbound.protocol!=='vless')refuse();const tag=str(inbound.tag,TAG);if(tags.has(tag)||tag.startsWith('REMNAWAVE_'))refuse();tags.add(tag);
 const settings=obj(inbound.settings);if(settings.decryption!=='none'||Object.prototype.hasOwnProperty.call(settings,'users')||Object.prototype.hasOwnProperty.call(settings,'testseed')||!Array.isArray(settings.clients))refuse();
 const defaultFlow=flow(settings.flow??'');const names=new Set<string>(),ids=new Set<string>();const users:ExpectedVlessUser[]=[];
 for(const raw of settings.clients){if(++total>MAX_USERS)refuse();const c=obj(raw);exactKeys(c,['id','email'],['flow','level']);const id=str(c.id,UUID),username=str(c.email,DECIMAL);if(ids.has(id)||names.has(username)||((c.level??0)!==0))refuse();ids.add(id);names.add(username);const cf=flow(c.flow??'');users.push({id,username,flow:cf||defaultFlow,level:0});}
 users.sort((a,b)=>a.username<b.username?-1:a.username>b.username?1:0);result.push({tag,users});}
 const hashes=obj(internals.hashes);exactKeys(hashes,['emptyConfig','inbounds']);if(typeof hashes.emptyConfig!=='string'||hashes.emptyConfig.length<1||hashes.emptyConfig.length>1024||!Array.isArray(hashes.inbounds))refuse();
 const seen=new Set<string>();for(const raw of hashes.inbounds){const h=obj(raw);exactKeys(h,['tag','usersCount','hash']);const tag=str(h.tag,TAG);const inbound=result.find(i=>i.tag===tag);if(!inbound||!inbound.users.length||seen.has(tag)||h.usersCount!==inbound.users.length)refuse();seen.add(tag);const set=new HashedSet(inbound.users.map(u=>u.id));try{if(h.hash!==set.hash64String)refuse();}finally{set.clear();}}
 if(result.some(i=>i.users.length>0&&!seen.has(i.tag)))refuse();result.sort((a,b)=>a.tag<b.tag?-1:a.tag>b.tag?1:0);return result;
}
export function challengeFor(body:unknown,operationId:string,nonce:string,generation:string,nodeUuid:string):PlainRecoveryChallenge{
 str(operationId,HEX32);str(nonce,HEX64);str(generation,DECIMAL);str(nodeUuid,UUID);expectedVlessUsers(body);if(obj(obj(obj(body).internals).metadata).uuid!==nodeUuid)refuse();
 const base={version:1 as const,operationId,nonce,generation,nodeUuid};return {...base,requestDigest:digest({...base,body})};
}
export function validateChallenge(body:unknown,challenge:PlainRecoveryChallenge):ExpectedVlessInbound[]{
 const c=obj(challenge);exactKeys(c,['version','operationId','nonce','generation','nodeUuid','requestDigest']);str(c.requestDigest,HEX64);if(c.version!==1)refuse();const expected=challengeFor(body,str(c.operationId,HEX32),str(c.nonce,HEX64),str(c.generation,DECIMAL),str(c.nodeUuid,UUID));if(expected.requestDigest!==c.requestDigest)refuse();return expectedVlessUsers(body);
}
// Exact @remnawave/xtls-sdk 0.17.0 decoded VLESS Account fields, verified
// against SDK tag commit 48c1172 and Xray v26.11.9 parser/MemAccount ToProto.
export function verifyDecodedUsers(expected:ExpectedVlessInbound,actual:unknown):void{
 if(!Array.isArray(actual)||actual.length!==expected.users.length)refuse();const map=new Map(expected.users.map(u=>[u.username,u]));
 for(const raw of actual){const a=obj(raw);exactKeys(a,['username','level','protocol','vless']);const u=map.get(str(a.username,DECIMAL));if(!u||a.protocol!=='vless'||a.level!==u.level)refuse();map.delete(u.username);const c=obj(a.vless);exactKeys(c,['id','flow','encryption','xorMode','seconds','padding','testpre','testseed'],['reverse']);if(c.id!==u.id||c.flow!==u.flow||c.encryption!==''||c.xorMode!==0||c.seconds!==0||c.padding!==''||c.reverse!==undefined||c.testpre!==0||!Array.isArray(c.testseed)||c.testseed.length!==0)refuse();}
 if(map.size!==0)refuse();
}
export function checkReceipt(body:unknown,challenge:PlainRecoveryChallenge,receipt:unknown):PlainAppliedReceipt{
 const expected=validateChallenge(body,challenge),r=obj(receipt);exactKeys(r,['version','operationId','nonce','generation','nodeUuid','requestDigest','effectiveConfigDigest','usersDigest','coreVersion','nodeVersion','nodeIncarnation','pid','startTicks','servedReads']);for(const key of ['version','operationId','nonce','generation','nodeUuid','requestDigest'] as const)if(r[key]!==challenge[key])refuse();
 str(r.effectiveConfigDigest,HEX64);str(r.nodeIncarnation,HEX64);str(r.nodeVersion,/^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?$/);if(r.nodeVersion==='0.0.0')refuse();if(r.usersDigest!==digest(expected)||r.coreVersion!=='26.11.9'||!Number.isSafeInteger(r.pid)||Number(r.pid)<1||!Number.isSafeInteger(r.servedReads)||Number(r.servedReads)<1||Number(r.servedReads)>16)refuse();str(r.startTicks,DECIMAL);return r as unknown as PlainAppliedReceipt;
}
