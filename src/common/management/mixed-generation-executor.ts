import type { XtlsApi } from '@remnawave/xtls-sdk';
import type { StartXrayCommand } from '@libs/contracts/commands';
import { digest, jsonWire } from './plain-vless-recovery';
import { requireCoreStopped, sameCore, type PlainCoreStatus, type PlainCoreIncarnation } from './plain-core-incarnation';
import { validateMixedChallenge, tlsAssetDigest, type MixedRuntimeReceipt, type MixedRuntimeChallenge } from './mixed-runtime-receipt';
import { observeMixedRuntime } from './mixed-runtime-observer';
import { targetMutationAdmission, type RecoveryLease } from './target-mutation-admission';

type Body = StartXrayCommand.Request;
function refuse(): never { throw new Error('MIXED_GENERATION_REFUSED'); }
export interface MixedApplyPort {
    sdk: XtlsApi;
    assertScope(): void;
    assertEngine(): Promise<void>;
    status(): Promise<PlainCoreStatus>;
    core(): Promise<PlainCoreIncarnation>;
    build(body: Body): Record<string,unknown>;
    stop(): Promise<void>;
    install(body: Body, config: Record<string,unknown>): Promise<void>;
    arm(lease: RecoveryLease, digest: string): void;
    start(): Promise<void>;
    ready(): Promise<boolean>;
    finish(lease: RecoveryLease, digest: string): number;
    effectiveConfig(): Promise<unknown>;
    identity(): { nodeVersion:string; nodeIncarnation:string };
    begin(): void;
    end(receipt:MixedRuntimeReceipt|null): void;
}
/** V2 sibling to virgin-Xray V1. Only a genuine in-process managed boot lease
 * may enter. No endpoint, external caller, or wider admission is introduced. */
export class MixedGenerationExecutor {
    private record: {lease:RecoveryLease;wire:Body;challenge:MixedRuntimeChallenge;receipt:MixedRuntimeReceipt}|null=null;
    constructor(private readonly port:MixedApplyPort,private readonly combined=false,private readonly fleet=false) {}
    public hasRecord():boolean { return this.record!==null; }
    private held(lease:RecoveryLease):void { if(this.fleet){targetMutationAdmission.assertFleetRecovery(lease);targetMutationAdmission.assertXrayRecovery(lease);}else if(this.combined){targetMutationAdmission.assertCombinedRecovery(lease);targetMutationAdmission.assertXrayRecovery(lease);}else targetMutationAdmission.assertPlainRecovery(lease); }
    private async verify(lease:RecoveryLease, receipt:MixedRuntimeReceipt):Promise<MixedRuntimeReceipt> {
        this.held(lease);
        const r=this.record;
        if(!r || r.lease!==lease || digest(r.receipt)!==digest(receipt)) return refuse();
        const identity=this.port.identity();
        if(identity.nodeIncarnation!==r.receipt.nodeIncarnation || identity.nodeVersion!==r.receipt.nodeVersion) return refuse();
        return observeMixedRuntime(r.wire,r.challenge,r.receipt.effectiveConfigDigest, identity.nodeVersion, identity.nodeIncarnation,r.receipt.servedReads,{
            sdk:this.port.sdk,effectiveConfig:()=>this.port.effectiveConfig(),core:()=>this.port.core(),assertHeld:()=>this.held(lease),
        },r.receipt);
    }
    public recheck(lease:RecoveryLease, receipt:MixedRuntimeReceipt):Promise<MixedRuntimeReceipt> {
        return targetMutationAdmission.runExclusive(lease,()=>this.verify(lease,receipt));
    }
    public apply(lease:RecoveryLease, body:Body, rawChallenge:MixedRuntimeChallenge, previous:MixedRuntimeReceipt|null):Promise<MixedRuntimeReceipt> {
        return targetMutationAdmission.runExclusive(lease,async()=>{
            this.held(lease);this.port.assertScope();
            const wire=jsonWire(body) as Body,challenge=jsonWire(rawChallenge) as MixedRuntimeChallenge;
            const expected=validateMixedChallenge(wire,challenge);
            if(lease.operationId!==challenge.operationId) return refuse();
            if(previous===null){if(this.record)return refuse();}
            else {
                if(previous.operationId!==challenge.operationId||previous.nodeUuid!==challenge.nodeUuid||previous.nonce===challenge.nonce||BigInt(challenge.generation)<=BigInt(previous.generation))return refuse();
                await this.verify(lease,previous);
            }
            await this.port.assertEngine();
            const status=await this.port.status(),before=status.up?await this.port.core():null;
            if(!before)requireCoreStopped(status);
            // Prepare and validate the generated configuration before stopping the core.
            const effective=this.port.build(jsonWire(wire) as Body);
            const effectiveDigest=digest(jsonWire(effective));
            if(tlsAssetDigest(effective,expected.identities.map(x=>x.tag))!==challenge.tlsDigest)return refuse();
            const identity=this.port.identity();
            this.port.begin();let receipt:MixedRuntimeReceipt|null=null;
            try {
                await this.port.stop();requireCoreStopped(await this.port.status());
                await this.port.install(jsonWire(wire) as Body,effective);
                this.port.arm(lease,effectiveDigest);
                await this.port.start();
                if(!await this.port.ready())return refuse();
                const started=await this.port.core();
                if(before&&sameCore(before,started))return refuse();
                const servedReads=this.port.finish(lease,effectiveDigest);
                const candidate=await observeMixedRuntime(wire,challenge,effectiveDigest,identity.nodeVersion,identity.nodeIncarnation,servedReads,{
                    sdk:this.port.sdk,effectiveConfig:()=>this.port.effectiveConfig(),
                    core:async()=>{const current=await this.port.core();if(!sameCore(started,current))return refuse();return current;},
                    assertHeld:()=>this.held(lease),
                });
                this.held(lease);
                receipt=candidate;
                this.record={lease,wire,challenge,receipt};
                return receipt;
            }finally{this.port.end(receipt);}
        });
    }
}
