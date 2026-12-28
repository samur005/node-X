import { createHash,createPublicKey,createPrivateKey,X509Certificate } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat,open,rename,readFile as readTextFile } from 'node:fs/promises';
import type { TLSSocket } from 'node:tls';
import { digest,PlainAppliedReceipt,PlainRecoveryChallenge } from './plain-vless-recovery';
import {validEpoch,type EpochIdentity} from './plain-private-wire';
import type { MixedRuntimeChallenge, MixedRuntimeReceipt } from './mixed-runtime-receipt';
const ROOT='/var/lib/remnawave-plain-recovery';
const HEX32=/^[0-9a-f]{32}$/,HEX64=/^[0-9a-f]{64}$/;const UUID=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
export type PrivateMarker=Readonly<EpochIdentity&{version:2;issuedMs:number;address:string;serverPin:string;caPin:string;clientPin:string;jwtPin:string;secret:string;expiresMs:number}>;
export type PrivateJournal=Readonly<{version:2;operationId:string;phase:'applying'|'applied';generation:string;claimId:string|null;previousReceiptDigest:string|null;challengeDigest:string;receiptDigest:string|null;nodeIncarnation:string|null}>;
const generation=(v:unknown):v is string=>typeof v==='string'&&/^[1-9][0-9]{0,18}$/.test(v)&&BigInt(v)<=9223372036854775807n;
export function validateJournal(raw:unknown):PrivateJournal{
 const j=object(raw,['version','operationId','phase','generation','claimId','previousReceiptDigest','challengeDigest','receiptDigest','nodeIncarnation']) as unknown as PrivateJournal;
 if(j.version!==2||!HEX32.test(j.operationId)||!generation(j.generation)||!HEX64.test(j.challengeDigest)||!['applying','applied'].includes(j.phase)||
 (j.claimId===null?j.previousReceiptDigest!==null:(!HEX32.test(j.claimId)||!j.previousReceiptDigest||!HEX64.test(j.previousReceiptDigest)))||
 (j.phase==='applying'?(j.receiptDigest!==null||j.nodeIncarnation!==null):(!j.receiptDigest||!j.nodeIncarnation||!HEX64.test(j.receiptDigest)||!HEX64.test(j.nodeIncarnation))))return refuse();
 return Object.freeze({...j});
}
export function nextClaim(previous:PrivateJournal,marker:PrivateMarker,challenge:PlainRecoveryChallenge,prior:PlainAppliedReceipt,claimId:string):PrivateJournal{
 if(previous.phase!=='applied'||previous.operationId!==marker.operationId||prior.operationId!==marker.operationId||challenge.operationId!==marker.operationId||
 prior.nodeUuid!==marker.nodeUuid||challenge.nodeUuid!==marker.nodeUuid||prior.generation!==previous.generation||digest(prior)!==previous.receiptDigest||
 prior.nodeIncarnation!==previous.nodeIncarnation||!generation(challenge.generation)||BigInt(challenge.generation)<=BigInt(previous.generation)||challenge.nonce===prior.nonce||!HEX32.test(claimId)||claimId===previous.claimId)return refuse();
 return validateJournal({version:2,operationId:marker.operationId,phase:'applying',generation:challenge.generation,claimId,previousReceiptDigest:previous.receiptDigest,challengeDigest:digest(challenge),receiptDigest:null,nodeIncarnation:null});
}
function refuse():never{throw new Error('PLAIN_PRIVATE_OPERATION_REFUSED');}
function object(v:unknown,keys:string[]):Record<string,unknown>{if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join(',')!==keys.slice().sort().join(','))return refuse();return v as Record<string,unknown>;}
function pin(value:Buffer|string|X509Certificate){const k=value instanceof X509Certificate?value.publicKey:createPublicKey(value);return createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');}
function cert(pem:unknown):X509Certificate{if(typeof pem!=='string'||!pem.startsWith('-----BEGIN CERTIFICATE-----\n')||!pem.trim().endsWith('-----END CERTIFICATE-----')||(pem.match(/-----BEGIN /g)||[]).length!==1)return refuse();return new X509Certificate(pem);}
export function validateMarker(raw:unknown,now=Date.now()):PrivateMarker{
 const d=object(raw,['version','operationId','nodeUuid','scopeDigest','authorityEpoch','issuedMs','address','serverPin','caPin','clientPin','jwtPin','secret','expiresMs']) as unknown as PrivateMarker;
 if(d.version!==2||!validEpoch(d.authorityEpoch)||!Number.isSafeInteger(d.issuedMs)||d.issuedMs>now+30000||!HEX32.test(d.operationId)||!UUID.test(d.nodeUuid)||typeof d.address!=='string'||! /^[a-z0-9.]{1,253}$/.test(d.address)||![d.serverPin,d.caPin,d.clientPin,d.jwtPin,d.scopeDigest,d.secret].every(x=>typeof x==='string'&&HEX64.test(x))||new Set([d.serverPin,d.caPin,d.clientPin,d.jwtPin]).size!==4||!Number.isSafeInteger(d.expiresMs)||d.expiresMs<=now||d.expiresMs-d.issuedMs>900000||d.expiresMs<=d.issuedMs)return refuse();
 const scope=createHash('sha256').update(JSON.stringify(['rwx-isolated-node-v1',d.nodeUuid,d.address,2222,d.serverPin,d.caPin,d.clientPin,d.jwtPin])).digest('hex');if(scope!==d.scopeDigest)return refuse();return Object.freeze({...d});
}
export function verifyLocalIssuer(marker:Pick<PrivateMarker,'caPin'|'serverPin'|'jwtPin'>,encoded:string|undefined):void{
 if(typeof encoded!=='string'||encoded.length>65536)return refuse();const d=object(JSON.parse(Buffer.from(encoded,'base64').toString('utf8')),['caCertPem','jwtPublicKey','nodeCertPem','nodeKeyPem']);
 const ca=cert(d.caCertPem),server=cert(d.nodeCertPem);if(typeof d.jwtPublicKey!=='string'||typeof d.nodeKeyPem!=='string'||!server.verify(ca.publicKey)||pin(ca)!==marker.caPin||pin(server)!==marker.serverPin||pin(d.jwtPublicKey)!==marker.jwtPin||createHash('sha256').update(createPublicKey(createPrivateKey(d.nodeKeyPem)).export({type:'spki',format:'der'})).digest('hex')!==marker.serverPin)return refuse();
}
export function verifyPeer(marker:Pick<PrivateMarker,'clientPin'>,socket:TLSSocket):void{
 if(socket.encrypted!==true||socket.authorized!==true)return refuse();const peer=socket.getPeerCertificate();if(!peer?.raw||pin(new X509Certificate(peer.raw))!==marker.clientPin)return refuse();
}
async function dir():Promise<void>{if(process.getuid?.()!==0)return refuse();for(const p of ['/var/lib',ROOT]){const st=await lstat(p);if(!st.isDirectory()||st.isSymbolicLink()||st.uid!==0||(p===ROOT?(st.mode&0o777)!==0o700:(st.mode&0o022)!==0))return refuse();}}
async function readFile(file:string,missing=false):Promise<unknown>{
 await dir();let f;try{f=await open(`${ROOT}/${file}`,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);}catch(e){if(missing&&(e as NodeJS.ErrnoException).code==='ENOENT')return null;throw e;}
 try{const s=await f.stat();if(!s.isFile()||s.uid!==0||s.nlink!==1||(s.mode&0o777)!==0o600||s.size<1||s.size>8192)return refuse();const b=Buffer.alloc(s.size+1);const {bytesRead}=await f.read(b,0,b.length,0);if(bytesRead!==s.size)return refuse();return JSON.parse(b.subarray(0,bytesRead).toString('utf8'));}finally{await f.close();}
}
async function syncDir():Promise<void>{const f=await open(ROOT,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);try{await f.sync();}finally{await f.close();}}
async function create(file:string,value:unknown):Promise<void>{await dir();const f=await open(`${ROOT}/${file}`,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);try{await f.writeFile(JSON.stringify(value));await f.sync();}finally{await f.close();}await syncDir();}
export class PrivateOperationFiles {
 async marker():Promise<PrivateMarker>{if(await readFile('operation.json.renew-pending',true)!==null)return refuse();const m=validateMarker(await readFile('operation.json'));verifyLocalIssuer(m,process.env.SECRET_KEY);return m;}
 async journal():Promise<PrivateJournal|null>{if(await readFile('state.pending',true))return refuse();const raw=await readFile('state.json',true);return raw===null?null:validateJournal(raw);}
 async begin(marker:PrivateMarker,challenge:PlainRecoveryChallenge):Promise<PrivateJournal>{
  if(await this.journal()||challenge.operationId!==marker.operationId||challenge.nodeUuid!==marker.nodeUuid)return refuse();
  const state=validateJournal({version:2,operationId:marker.operationId,phase:'applying',generation:challenge.generation,claimId:null,previousReceiptDigest:null,challengeDigest:digest(challenge),receiptDigest:null,nodeIncarnation:null});
  await create('state.json',state);return state;
 }
 private async transition(previous:PrivateJournal,next:PrivateJournal):Promise<PrivateJournal>{
  const now=await this.journal();if(!now||digest(now)!==digest(previous))return refuse();
  await create('state.pending',next);
  // One-use claim identity durable across every previous generation. Any
  // duplicate, existing file or crash leaves pending and quarantines.
  if(next.phase==='applying'&&next.claimId!==null)await create('claim-'+next.claimId+'.json',{version:2,operationId:next.operationId,claimId:next.claimId,generation:next.generation,challengeDigest:next.challengeDigest,previousReceiptDigest:next.previousReceiptDigest});
  const again=await readFile('state.json');if(!again||digest(again)!==digest(previous))return refuse();
  await rename(ROOT+'/state.pending',ROOT+'/state.json');await syncDir();return next;
 }
 async beginClaim(previous:PrivateJournal,marker:PrivateMarker,challenge:PlainRecoveryChallenge,prior:PlainAppliedReceipt,claimId:string):Promise<PrivateJournal>{
  return this.transition(previous,nextClaim(previous,marker,challenge,prior,claimId));
 }
 async applied(previous:PrivateJournal,receipt:PlainAppliedReceipt):Promise<PrivateJournal>{
  if(previous.phase!=='applying'||receipt.operationId!==previous.operationId||receipt.generation!==previous.generation||
  digest({version:receipt.version,operationId:receipt.operationId,nodeUuid:receipt.nodeUuid,nonce:receipt.nonce,generation:receipt.generation,requestDigest:receipt.requestDigest})!==previous.challengeDigest)return refuse();
  const next=validateJournal({...previous,phase:'applied',receiptDigest:digest(receipt),nodeIncarnation:receipt.nodeIncarnation});return this.transition(previous,next);
 }
}

/** Product startup: never adopt an old target lease after process loss.
 * An independently installed managed scope env seal is required for a fresh
 * epoch-1 operation; missing mount, old/pending journal or marker mismatch
 * quarantines. Normal unmanaged nodes have no seal and no directory.
 */
export async function plainBootDisposition(expectedScope:string|undefined):Promise<'ordinary'|'initial'|'quarantined'>{
 try{
  try{await lstat(ROOT);}catch(e){if((e as NodeJS.ErrnoException).code==='ENOENT')return expectedScope===undefined?'ordinary':'quarantined';throw e;}
  if(typeof expectedScope!=='string'||!HEX64.test(expectedScope))return 'quarantined';
  const f=new PrivateOperationFiles(),m=await f.marker();
  if(m.scopeDigest!==expectedScope||m.authorityEpoch!=='1'||await f.journal()!==null)return 'quarantined';
  return 'initial';
 }catch{return 'quarantined';}
}

/** Mount identity is externally attested by the commissioning worker. Locally
 * require an exact persistent mount boundary as well as root-owned files. */
export async function freshManagedMarker(expectedScope:string|undefined):Promise<PrivateMarker|null>{
 if(typeof expectedScope!=='string'||!HEX64.test(expectedScope))return null;
 try{
  const mounts=(await readTextFile('/proc/self/mountinfo','utf8')).split('\n').filter(line=>{
   const f=line.split(' ');return f[4]===ROOT&&f[5]?.split(',').includes('rw');
  });
  if(mounts.length!==1)return null;
  const f=new PrivateOperationFiles(),m=await f.marker();
  return m.scopeDigest===expectedScope&&m.authorityEpoch==='1'&&await f.journal()===null?m:null;
 }catch{return null;}
}

// Version 3 is an explicitly different root-installed authority and uses the
// SAME state/claim files as V1, never a parallel journal on the same node.
export type MixedPrivateMarker=Readonly<Omit<PrivateMarker,'version'>&{version:3}>;
export type MixedPrivateJournal=Readonly<Omit<PrivateJournal,'version'>&{version:3}>;
const markerKeys=['version','operationId','nodeUuid','scopeDigest','authorityEpoch','issuedMs','address','serverPin','caPin','clientPin','jwtPin','secret','expiresMs'];
export function validateMixedMarker(raw:unknown,now=Date.now()):MixedPrivateMarker{
 const m=object(raw,markerKeys) as unknown as MixedPrivateMarker;
 if(m.version!==3)return refuse();
 const base=[m.nodeUuid,m.address,2222,m.serverPin,m.caPin,m.clientPin,m.jwtPin];
 const scope=createHash('sha256').update(JSON.stringify(['rwx-isolated-node-mixed-v2',...base])).digest('hex');
 if(m.scopeDigest!==scope)return refuse();
 validateMarker({...m,version:2,scopeDigest:createHash('sha256').update(JSON.stringify(['rwx-isolated-node-v1',...base])).digest('hex')},now);
 return Object.freeze({...m});
}
function validateMixedJournal(raw:unknown):MixedPrivateJournal{
 const j=object(raw,['version','operationId','phase','generation','claimId','previousReceiptDigest','challengeDigest','receiptDigest','nodeIncarnation']) as unknown as MixedPrivateJournal;
 if(j.version!==3)return refuse();validateJournal({...j,version:2});return Object.freeze({...j});
}
export function mixedChallengeFromReceipt(r:MixedRuntimeReceipt):MixedRuntimeChallenge{
 return {version:r.version,operationId:r.operationId,nodeUuid:r.nodeUuid,nonce:r.nonce,generation:r.generation,requestDigest:r.requestDigest,assetGeneration:r.assetGeneration,tlsDigest:r.tlsDigest};
}
export class MixedPrivateOperationFiles {
 async marker():Promise<MixedPrivateMarker>{if(await readFile('operation.json.renew-pending',true)!==null)return refuse();const m=validateMixedMarker(await readFile('operation.json'));verifyLocalIssuer(m,process.env.SECRET_KEY);return m;}
 async journal():Promise<MixedPrivateJournal|null>{if(await readFile('state.pending',true)!==null)return refuse();const raw=await readFile('state.json',true);return raw===null?null:validateMixedJournal(raw);}
 async begin(marker:MixedPrivateMarker,c:MixedRuntimeChallenge):Promise<MixedPrivateJournal>{
  if(await this.journal()||c.version!==2||c.operationId!==marker.operationId||c.nodeUuid!==marker.nodeUuid)return refuse();
  const state=validateMixedJournal({version:3,operationId:marker.operationId,phase:'applying',generation:c.generation,claimId:null,previousReceiptDigest:null,challengeDigest:digest(c),receiptDigest:null,nodeIncarnation:null});
  await create('state.json',state);return state;
 }
 private async transition(previous:MixedPrivateJournal,next:MixedPrivateJournal):Promise<MixedPrivateJournal>{
  const current=await this.journal();if(!current||digest(current)!==digest(previous))return refuse();
  await create('state.pending',next);
  if(next.phase==='applying'&&next.claimId!==null)await create('claim-'+next.claimId+'.json',{version:3,operationId:next.operationId,claimId:next.claimId,generation:next.generation,challengeDigest:next.challengeDigest,previousReceiptDigest:next.previousReceiptDigest});
  const again=await readFile('state.json');if(!again||digest(again)!==digest(previous))return refuse();
  await rename(ROOT+'/state.pending',ROOT+'/state.json');await syncDir();return next;
 }
 async beginClaim(previous:MixedPrivateJournal,m:MixedPrivateMarker,c:MixedRuntimeChallenge,prior:MixedRuntimeReceipt,claimId:string):Promise<MixedPrivateJournal>{
  if(previous.phase!=='applied'||previous.operationId!==m.operationId||prior.version!==2||c.version!==2||prior.operationId!==m.operationId||c.operationId!==m.operationId||prior.nodeUuid!==m.nodeUuid||c.nodeUuid!==m.nodeUuid||prior.generation!==previous.generation||digest(prior)!==previous.receiptDigest||prior.nodeIncarnation!==previous.nodeIncarnation||!generation(c.generation)||BigInt(c.generation)<=BigInt(previous.generation)||c.nonce===prior.nonce||!HEX32.test(claimId)||claimId===previous.claimId)return refuse();
  return this.transition(previous,validateMixedJournal({version:3,operationId:m.operationId,phase:'applying',generation:c.generation,claimId,previousReceiptDigest:previous.receiptDigest,challengeDigest:digest(c),receiptDigest:null,nodeIncarnation:null}));
 }
 async applied(previous:MixedPrivateJournal,r:MixedRuntimeReceipt):Promise<MixedPrivateJournal>{
  if(previous.phase!=='applying'||r.version!==2||r.operationId!==previous.operationId||r.generation!==previous.generation||digest(mixedChallengeFromReceipt(r))!==previous.challengeDigest)return refuse();
  return this.transition(previous,validateMixedJournal({...previous,phase:'applied',receiptDigest:digest(r),nodeIncarnation:r.nodeIncarnation}));
 }
}
export async function freshMixedManagedMarker(scope:string|undefined):Promise<MixedPrivateMarker|null>{
 if(typeof scope!=='string'||!HEX64.test(scope))return null;
 try{
  const mounts=(await readTextFile('/proc/self/mountinfo','utf8')).split('\n').filter(line=>{const f=line.split(' ');return f[4]===ROOT&&f[5]?.split(',').includes('rw');});
  if(mounts.length!==1)return null;
  const f=new MixedPrivateOperationFiles(),m=await f.marker();return m.scopeDigest===scope&&m.authorityEpoch==='1'&&await f.journal()===null?m:null;
 }catch{return null;}
}
