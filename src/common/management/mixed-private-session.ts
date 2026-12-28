import type { TLSSocket } from 'node:tls';
import type { StartXrayCommand } from '@libs/contracts/commands';
import { digest } from './plain-vless-recovery';
import { checkMixedReceipt, MixedRuntimeChallenge, MixedRuntimeReceipt, validateMixedChallenge } from './mixed-runtime-receipt';
import { makeMixedPrivateResponse,validateMixedPrivateRequest,MixedPrivateResponse } from './mixed-private-wire';
import { MixedPrivateMarker,MixedPrivateJournal,MixedPrivateOperationFiles,verifyPeer } from './plain-private-operation';
import {MixedAuthorityEpochGate} from './mixed-authority-epoch';
import { RecoveryLease,targetMutationAdmission } from './target-mutation-admission';
export interface ActualMixedRecovery {
 applyMixedGeneration(lease:RecoveryLease,body:StartXrayCommand.Request,challenge:MixedRuntimeChallenge,prior:MixedRuntimeReceipt|null):Promise<MixedRuntimeReceipt>;
 recheckMixedGeneration(lease:RecoveryLease,receipt:MixedRuntimeReceipt):Promise<MixedRuntimeReceipt>;
}
type Files=Pick<MixedPrivateOperationFiles,'marker'|'journal'|'begin'|'beginClaim'|'applied'>;
function refuse():never{throw new Error('MIXED_PRIVATE_SESSION_REFUSED');}
export class MixedPrivateSession {
 private readonly epochs=new MixedAuthorityEpochGate();private busy=false;
 private session:{lease:RecoveryLease;receipt:MixedRuntimeReceipt;journal:MixedPrivateJournal}|null=null;
 constructor(private readonly files:Files,private readonly recovery:ActualMixedRecovery,private readonly initialIdentity:Readonly<{operationId:string;scopeDigest:string;nodeUuid:string}>){}
 async dispatch(socket:TLSSocket,body:unknown,signature:unknown):Promise<{response:MixedPrivateResponse;mac:string}>{
  // Before any state observation or mutation, actual authorized TLS peer pin,
  // local issuer and root-private exact operation HMAC are independently checked.
  const marker=await this.files.marker();
  if(marker.operationId!==this.initialIdentity.operationId||marker.scopeDigest!==this.initialIdentity.scopeDigest||marker.nodeUuid!==this.initialIdentity.nodeUuid)return refuse();
  verifyPeer(marker,socket);
  const request=validateMixedPrivateRequest(body,signature,marker.secret,marker);
  this.epochs.accept(marker,request.action,request.nonce,this.busy);
  const reply=(status:'not_started'|'applied'|'quarantined',payload:unknown={})=>makeMixedPrivateResponse(request,status,payload,marker.secret);
  if(this.busy)return reply('quarantined');this.busy=true;
  try{
   const journal=await this.files.journal();
   if(request.action==='status'){
    if(!journal&&!this.session)return reply(marker.authorityEpoch==='1'?'not_started':'quarantined');
    if(targetMutationAdmission.status().tainted||!journal||!this.session||journal.phase!=='applied'||digest(journal)!==digest(this.session.journal))return reply('quarantined');
    return reply('applied',{receipt:this.session.receipt});
   }
   if(request.action==='apply'){
    if(journal||this.session||marker.authorityEpoch!=='1')return reply('quarantined');
    const p=request.payload as {body:StartXrayCommand.Request;challenge:MixedRuntimeChallenge};
    validateMixedChallenge(p.body,p.challenge);if(p.challenge.operationId!==marker.operationId||p.challenge.nodeUuid!==marker.nodeUuid)return reply('quarantined');
    const lease=targetMutationAdmission.acquire(marker.operationId);
    // Durable exact journal BEFORE actual Xray mutation. Never adopt or replay
    // incomplete/old-process journal; a process restart requires new approval.
    const pending=await this.files.begin(marker,p.challenge);
    const receipt=checkMixedReceipt(p.body,p.challenge,await this.recovery.applyMixedGeneration(lease,p.body,p.challenge,null),p.challenge.assetGeneration);
    const completed=await this.files.applied(pending,receipt);
    this.session={lease,receipt,journal:completed};return reply('applied',{receipt});
   }
   if(targetMutationAdmission.status().tainted||!journal||!this.session||journal.phase!=='applied'||digest(journal)!==digest(this.session.journal))return reply('quarantined');
   if(request.action==='reconcile'){
    const p=request.payload as {body:StartXrayCommand.Request;challenge:MixedRuntimeChallenge;previousReceipt:MixedRuntimeReceipt;claimId:string};
    validateMixedChallenge(p.body,p.challenge);
    if(digest(p.previousReceipt)!==digest(this.session.receipt))return reply('quarantined');
    // Persist next generation and claim before any target change. A crash
    // leaves applying/pending, and target never adopts it after restart.
    const pending=await this.files.beginClaim(journal,marker,p.challenge,p.previousReceipt,p.claimId);
    const receipt=checkMixedReceipt(p.body,p.challenge,await this.recovery.applyMixedGeneration(this.session.lease,p.body,p.challenge,p.previousReceipt),p.challenge.assetGeneration);
    if(receipt.nodeIncarnation!==p.previousReceipt.nodeIncarnation)return reply('quarantined');
    const completed=await this.files.applied(pending,receipt);
    this.session={lease:this.session.lease,receipt,journal:completed};return reply('applied',{receipt});
   }
   const r=(request.payload as {receipt:MixedRuntimeReceipt}).receipt;
   if(digest(r)!==digest(this.session.receipt))return reply('quarantined');
   const receipt=await this.recovery.recheckMixedGeneration(this.session.lease,r);if(digest(receipt)!==digest(r))return reply('quarantined');
   return reply('applied',{receipt});
  }catch{return reply('quarantined');}finally{this.busy=false;}
 }
}
