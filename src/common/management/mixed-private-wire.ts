import { createHmac,timingSafeEqual } from 'node:crypto';
import { digest, jsonWire } from './plain-vless-recovery';
export const MIXED_PRIVATE_PATH='/node/private/management/mixed-xray';
const HEX32=/^[0-9a-f]{32}$/,HEX64=/^[0-9a-f]{64}$/;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export type MixedPrivateAction='apply'|'reconcile'|'status'|'recheck';
export type MixedPrivateStatus='not_started'|'applied'|'quarantined';
export interface MixedPrivateIdentity{operationId:string;nodeUuid:string;scopeDigest:string}
export interface MixedEpochIdentity extends MixedPrivateIdentity{authorityEpoch:string}
export interface MixedPrivateRequest extends MixedEpochIdentity{version:3;nonce:string;time:number;action:MixedPrivateAction;payload:unknown}
export interface MixedPrivateResponse extends MixedEpochIdentity{version:3;nonce:string;action:MixedPrivateAction;status:MixedPrivateStatus;payload:unknown}
function refuse():never{throw new Error('MIXED_PRIVATE_WIRE_REFUSED');}
function object(v:unknown,keys:string[]):Record<string,unknown>{if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join(',')!==keys.slice().sort().join(','))return refuse();return v as Record<string,unknown>;}
function validId(i:MixedPrivateIdentity){return typeof i.operationId==='string'&&HEX32.test(i.operationId)&&typeof i.nodeUuid==='string'&&UUID.test(i.nodeUuid)&&typeof i.scopeDigest==='string'&&HEX64.test(i.scopeDigest);}
export function validEpoch(e:unknown):e is string{return typeof e==='string'&&/^[1-9][0-9]{0,9}$/.test(e);}
function sameId(a:MixedEpochIdentity,b:MixedEpochIdentity){return a.operationId===b.operationId&&a.nodeUuid===b.nodeUuid&&a.scopeDigest===b.scopeDigest&&validEpoch(a.authorityEpoch)&&a.authorityEpoch===b.authorityEpoch;}
export function signMixedPrivateWire(secret:string,direction:'request'|'response',doc:unknown):string{
 if(!HEX64.test(secret))return refuse();return createHmac('sha256',Buffer.from(secret,'hex')).update(`rwx-mixed-private-v3\n${direction}\n${digest(doc)}`).digest('hex');
}
function verify(secret:string,direction:'request'|'response',doc:unknown,signature:unknown){if(typeof signature!=='string'||!HEX64.test(signature)||!timingSafeEqual(Buffer.from(signature,'hex'),Buffer.from(signMixedPrivateWire(secret,direction,doc),'hex')))refuse();}
export function validateMixedPrivateRequest(raw:unknown,signature:unknown,secret:string,identity:MixedEpochIdentity,now=Date.now()):MixedPrivateRequest{
 const o=object(raw,['version','operationId','nodeUuid','scopeDigest','authorityEpoch','nonce','time','action','payload']);const d=o as unknown as MixedPrivateRequest;
 if(d.version!==3||!validId(d)||!sameId(d,identity)||typeof d.nonce!=='string'||!HEX64.test(d.nonce)||!Number.isSafeInteger(d.time)||Math.abs(now-d.time)>30_000||!['apply','reconcile','status','recheck'].includes(d.action))return refuse();
 if(d.action==='apply')object(d.payload,['body','challenge']);else if(d.action==='reconcile'){const p=object(d.payload,['body','challenge','previousReceipt','claimId']);if(typeof p.claimId!=='string'||!HEX32.test(p.claimId))return refuse();}else if(d.action==='recheck')object(d.payload,['receipt']);else object(d.payload,[]);
 // Canonical digest bounds body size/depth; verify exact signed request before action.
 verify(secret,'request',d,signature);return d;
}
export function makeMixedPrivateResponse(request:MixedPrivateRequest,status:MixedPrivateStatus,payload:unknown,secret:string):{response:MixedPrivateResponse;mac:string}{
 const response={version:3 as const,authorityEpoch:request.authorityEpoch,operationId:request.operationId,nodeUuid:request.nodeUuid,scopeDigest:request.scopeDigest,nonce:request.nonce,action:request.action,status,payload:jsonWire(payload)};
 if(status==='applied')object(response.payload,['receipt']);else object(response.payload,[]);
 return {response,mac:signMixedPrivateWire(secret,'response',response)};
}
export function validateMixedPrivateResponse(raw:unknown,request:MixedPrivateRequest,secret:string):MixedPrivateResponse{
 const envelope=object(raw,['response','mac']);const d=object(envelope.response,['version','operationId','nodeUuid','scopeDigest','authorityEpoch','nonce','action','status','payload']) as unknown as MixedPrivateResponse;
 if(d.version!==3||!sameId(d,request)||d.nonce!==request.nonce||d.action!==request.action||!['not_started','applied','quarantined'].includes(d.status))return refuse();
 if(d.status==='applied')object(d.payload,['receipt']);else object(d.payload,[]);verify(secret,'response',d,envelope.mac);return d;
}
