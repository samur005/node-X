import type { StartXrayCommand } from '@libs/contracts/commands';
import { digest,jsonWire } from './plain-vless-recovery';
import { targetMutationAdmission,type RecoveryLease,type SidecarFamily } from './target-mutation-admission';
import { MixedGenerationExecutor } from './mixed-generation-executor';
import { checkCombinedReceipt,validateCombinedChallenge,exactSidecars,type CombinedChallenge,type CombinedReceipt,type CombinedSidecars } from './combined-runtime-receipt';
import { observeSidecar,type SidecarObservedPort } from './combined-sidecar-observer';
import type { IQwdttSidecarConfig } from '@integration-modules/qwdtt/qwdtt.types';
import { disabledMieruConfig,type IMieruSidecarConfig } from '@integration-modules/mieru/mieru.types';
function refuse():never{throw Error('COMBINED_RUNTIME_APPLY_REFUSED');}
export interface CombinedPorts {qwdtt:SidecarObservedPort&{reconcile(config:IQwdttSidecarConfig):Promise<{error:string|null}>};mieru:SidecarObservedPort&{reconcile(config:IMieruSidecarConfig):Promise<{error:string|null}>}}
const disabledQwdtt:IQwdttSidecarConfig={enabled:false,listenAddr:'0.0.0.0:56000',wgPort:56001,dns:'8.8.8.8',mainPassword:'disabled',users:[]};
/** Inner actual Xray + exact two-sidecar apply under same unreleased combined
 * lease; not callable by V1/V2 dispatcher. No success on partial sidecars.
 * Independent authenticated traffic proof still required by panel. */
export class CombinedRuntimeExecutor {
 private busy=false;
 private record:{lease:RecoveryLease;body:StartXrayCommand.Request;sidecars:CombinedSidecars;challenge:CombinedChallenge;receipt:CombinedReceipt}|null=null;
 constructor(private readonly xray:MixedGenerationExecutor,private readonly ports:(lease:RecoveryLease)=>CombinedPorts){}
 private async witnesses(lease:RecoveryLease,sidecars:CombinedSidecars,apply:boolean){
  return targetMutationAdmission.runExclusive(lease,async()=>{
   targetMutationAdmission.assertCombinedRecovery(lease);const p=this.ports(lease);
   const q=await targetMutationAdmission.runSidecar(lease,'qwdtt',async()=>{if(apply&&(await p.qwdtt.reconcile(sidecars.qwdtt??disabledQwdtt)).error!==null)return refuse();return observeSidecar('qwdtt',sidecars.qwdtt,p.qwdtt,apply);});
   const m=await targetMutationAdmission.runSidecar(lease,'mieru',async()=>{if(apply&&(await p.mieru.reconcile(sidecars.mieru??disabledMieruConfig())).error!==null)return refuse();return observeSidecar('mieru',sidecars.mieru,p.mieru);});
   targetMutationAdmission.assertCombinedRecovery(lease);return [q,m];
  });
 }
 public async apply(lease:RecoveryLease,body:StartXrayCommand.Request,raw:unknown,challenge:CombinedChallenge,previous:CombinedReceipt|null):Promise<CombinedReceipt>{
   if(this.busy)return refuse();this.busy=true;try{
   const wire=jsonWire(body) as StartXrayCommand.Request,sidecars=exactSidecars(jsonWire(raw)),c=validateCombinedChallenge(wire,sidecars,challenge);
   if(lease.operationId!==c.xray.operationId)return refuse();if(previous){await this.verify(lease,previous);if(BigInt(c.xray.generation)<=BigInt(previous.xray.generation))return refuse();}else if(this.record)return refuse();
   const xr=await this.xray.apply(lease,wire,c.xray,previous?.xrayReceipt??null),sidecarWitnesses=await this.witnesses(lease,sidecars,true);
   const receipt=Object.freeze({...c,xrayReceipt:xr,sidecarWitnesses});try{checkCombinedReceipt(wire,sidecars,c,receipt);}catch(e){targetMutationAdmission.noteRuntimeInvalidation();throw e;}
   this.record={lease,body:wire,sidecars,challenge:c,receipt};return receipt;
   }finally{this.busy=false;}
 }
 public async recheck(lease:RecoveryLease,r:CombinedReceipt):Promise<CombinedReceipt>{if(this.busy)return refuse();this.busy=true;try{return await this.verify(lease,r);}finally{this.busy=false;}}
 private async verify(lease:RecoveryLease,r:CombinedReceipt):Promise<CombinedReceipt>{
   const old=this.record;if(!old||old.lease!==lease||digest(old.receipt)!==digest(r))return refuse();
   const xr=await this.xray.recheck(lease,r.xrayReceipt),sidecarWitnesses=await this.witnesses(lease,old.sidecars,false);
   const fresh={...old.challenge,xrayReceipt:xr,sidecarWitnesses};checkCombinedReceipt(old.body,old.sidecars,old.challenge,fresh);if(digest(fresh)!==digest(r)){targetMutationAdmission.noteRuntimeInvalidation();return refuse();}return old.receipt;
 }
}
