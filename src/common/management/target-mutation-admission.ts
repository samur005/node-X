import { AsyncLocalStorage } from 'node:async_hooks';

// Staged single Node-X process gate. No endpoint, no caller-serializable
// credential, no activation in current product. Existing operations retain
// their concurrency when no exclusive recovery lease exists.
export class RecoveryAdmissionRefused extends Error {
    constructor() { super('TARGET_MUTATION_ADMISSION_REFUSED'); this.name = 'RecoveryAdmissionRefused'; }
}
export type RecoveryLease = Readonly<{ readonly operationId: string; readonly nonce: symbol }>;
export type SidecarFamily='qwdtt'|'mieru'|'awg'|'olcrtc'|'singbox';
export type RecoveryKind='plain'|'combined'|'fleet';
const allowedFamily=(kind:RecoveryKind,family:SidecarFamily)=>kind==='fleet'?['qwdtt','mieru','awg','olcrtc','singbox'].includes(family):kind==='combined'&&['qwdtt','mieru'].includes(family);
type LeaseState = { token: RecoveryLease; kind:RecoveryKind;tainted: boolean; run: RunState | null };
type RunState = { lease: LeaseState; open: boolean;sidecar:SidecarScope|null };
type SidecarScope={family:SidecarFamily;run:RunState;open:boolean};
type PlannedExit = {family:SidecarFamily;scope:SidecarScope};
const refuse = (): never => { throw new RecoveryAdmissionRefused(); };
export class TargetMutationAdmission {
    private readonly context = new AsyncLocalStorage<RunState>();
    private readonly sidecarContext = new AsyncLocalStorage<SidecarScope>();
    private lease: LeaseState | null = null;
    private active = 0;
    private epoch = 0n;
    private plainUnsafe = false;
    private bootQuarantined=false;
    private managedBootOperation:string|null=null;
    private managedBootKind:RecoveryKind='plain';
    private readonly plannedExits=new WeakMap<object,PlannedExit>();

    public status(): Readonly<{ active: number; epoch: string; exclusive: boolean; tainted: boolean; plainUnsafe: boolean }> {
        return Object.freeze({ active:this.active,epoch:this.epoch.toString(),exclusive:this.lease!==null,tainted:this.bootQuarantined||(this.lease?.tainted??false),plainUnsafe:this.plainUnsafe });
    }
    /** Startup state could not be adopted. No public mutations or new
     * lease after boot without separately qualified reinstallation. */
    public quarantineBoot():void{this.bootQuarantined=true;this.plainUnsafe=true;if(this.lease)this.lease.tainted=true;}
    public reserveManagedBoot(operationId:string,kind:RecoveryKind='plain'):void{
        if(this.bootQuarantined||this.managedBootOperation!==null||this.lease||this.active!==0||this.plainUnsafe||!/^[0-9a-f]{32}$/.test(operationId)||!['plain','combined','fleet'].includes(kind))return refuse();
        this.managedBootOperation=operationId;this.managedBootKind=kind;
    }
    public acquire(operationId: string): RecoveryLease {
        if (this.bootQuarantined || this.managedBootOperation!==operationId || !/^[0-9a-f]{32}$/.test(operationId) || this.lease || this.active!==0 || this.context.getStore()) return refuse();
        const token=Object.freeze({ operationId,nonce:Symbol('target-recovery-lease') });
        this.lease={token,kind:this.managedBootKind,tainted:false,run:null};return token;
    }
    private exact(token: RecoveryLease): LeaseState {
        if (!this.lease || this.lease.token!==token) return refuse();
        return this.lease;
    }
    private rejected(): never {
        // A refused ordinary mutation may otherwise be lost by a caller that
        // acknowledges failed jobs; conservatively quarantine, never release.
        if (this.lease) this.lease.tainted=true;
        return refuse();
    }
    public noteRuntimeInvalidation(): void {
        // Process exit/error cannot be prevented by admission. Invalidate
        // private recovery proof without throwing from event callbacks.
        this.epoch++;this.plainUnsafe=true;
        if (this.lease) this.lease.tainted=true;
    }
    public ordinary<T>(operation: () => T,disqualifiesPlain=false,family?:SidecarFamily): T {
        if(this.bootQuarantined)return this.rejected();
        const context=this.context.getStore(), scope=this.sidecarContext.getStore();
        if (scope&&(!scope.open||scope.run!==context||context.sidecar!==scope))return this.rejected();
        if (context) {
            // Detached work inherits ALS, but cannot outlive its exact run.
            if (!context.open || this.lease!==context.lease || this.lease.run!==context) return this.rejected();
        } else if (this.lease||this.managedBootOperation!==null) return this.rejected();
        if (disqualifiesPlain) {
            if(context){if(!family||!allowedFamily(context.lease.kind,family)||!scope||scope.family!==family||context.sidecar!==scope)return this.rejected();}
            else this.plainUnsafe=true;
        }else if(context?.sidecar!==null&&context?.sidecar!==undefined)return this.rejected();
        this.active++;this.epoch++;
        let done=false;
        const finish=()=>{if(!done){done=true;this.active--;}};
        const failed=()=>{if(context)context.lease.tainted=true;finish();};
        try {
            const result=operation();
            if (result && (typeof result==='object' || typeof result==='function') && typeof (result as unknown as PromiseLike<unknown>).then==='function') {
                return Promise.resolve(result).then(v=>{finish();return v;},e=>{failed();throw e;}) as T;
            }
            finish();return result;
        } catch(error) { failed();throw error; }
    }
    public assertPlainRecovery(token: RecoveryLease): void {
        const lease=this.exact(token),context=this.context.getStore();
        if(lease.kind!=='plain'||this.plainUnsafe||lease.tainted||!context?.open||context.lease!==lease||lease.run!==context)return refuse();
    }
    public assertCombinedRecovery(token:RecoveryLease):void{
        const l=this.exact(token),c=this.context.getStore();if(l.kind!=='combined'||this.plainUnsafe||l.tainted||!c?.open||c.lease!==l||l.run!==c)return refuse();
    }
    public assertFleetRecovery(token:RecoveryLease):void{
        const l=this.exact(token),c=this.context.getStore();if(l.kind!=='fleet'||this.plainUnsafe||l.tainted||!c?.open||c.lease!==l||l.run!==c)return refuse();
    }
    public assertXrayRecovery(token:RecoveryLease):void{
        const l=this.exact(token);if(l.kind==='plain')return this.assertPlainRecovery(token);if(l.kind==='combined')this.assertCombinedRecovery(token);else this.assertFleetRecovery(token);
        if(this.context.getStore()?.sidecar!==null)return refuse();
    }
    public async runSidecar<T>(token:RecoveryLease,family:SidecarFamily,op:()=>Promise<T>):Promise<T>{
        const l=this.exact(token);if(l.kind==='fleet')this.assertFleetRecovery(token);else this.assertCombinedRecovery(token);const c=this.context.getStore()!;
        if(c.sidecar!==null||this.sidecarContext.getStore()||this.active!==0||!allowedFamily(l.kind,family))return refuse();
        const scope:SidecarScope={family,run:c,open:true};c.sidecar=scope;
        try{return await this.sidecarContext.run(scope,op);}finally{scope.open=false;c.sidecar=null;}
    }
    public inCombinedSidecar(family:SidecarFamily):boolean{
        const c=this.context.getStore(),scope=this.sidecarContext.getStore();return !!c?.open&&c.lease===this.lease&&c.lease.run===c&&allowedFamily(c.lease.kind,family)&&!c.lease.tainted&&!!scope?.open&&scope.family===family&&scope.run===c&&c.sidecar===scope;
    }
    /** Only an exact process deliberately stopped inside the qualified scoped
     * mutation may avoid the normal unexpected-exit quarantine. */
    public expectSidecarExit(family:SidecarFamily,child:object):void{
        if(!this.inCombinedSidecar(family))return;
        if(this.plannedExits.has(child))return this.rejected();this.plannedExits.set(child,{family,scope:this.sidecarContext.getStore()!});
    }
    public noteSidecarExit(family:SidecarFamily,child:object):void{
        const p=this.plannedExits.get(child);this.plannedExits.delete(child);
        if(p&&p.family===family&&p.scope.open&&p.scope.run.open&&p.scope.run.lease===this.lease&&p.scope.run.lease.run===p.scope.run&&p.scope.run.sidecar===p.scope&&!p.scope.run.lease.tainted){this.epoch++;return;}
        this.noteRuntimeInvalidation();
    }
    public async runExclusive<T>(token: RecoveryLease, operation: () => Promise<T>): Promise<T> {
        const lease=this.exact(token);
        if (lease.tainted || lease.run || this.active!==0 || this.context.getStore()) return refuse();
        const run:RunState={lease,open:true,sidecar:null};lease.run=run;
        try {
            const result=await this.context.run(run,operation);
            if (this.active!==0 || lease.tainted) {lease.tainted=true;return refuse();}
            return result;
        } catch(error) {lease.tainted=true;throw error;}
        finally { run.open=false;lease.run=null;if(this.active!==0)lease.tainted=true; }
    }
    public release(token: RecoveryLease): void {
        const lease=this.exact(token);
        if (lease.tainted || lease.run || this.active!==0 || this.context.getStore()) return refuse();
        // Private future coordinator must prove current generation, applied
        // runtime incarnation and queue reconciliation BEFORE it calls this.
        // No timeout/finally auto-release; uncertain lease stays quarantined.
        this.lease=null;
    }
}
export const targetMutationAdmission = new TargetMutationAdmission();
export function TrackedMutation(mode: 'sync' | 'async' = 'sync', disqualifiesPlain=false,family?:SidecarFamily): MethodDecorator {
    return (_target,_property,descriptor)=>{
        const original=descriptor.value;
        if (typeof original!=='function') throw new Error('Tracked mutation method unavailable');
        // Preserve the public failure shape: Promise-returning source methods
        // must reject rather than unexpectedly throw at call time.
        descriptor.value=(mode==='async'
            ? async function(this:unknown,...args:unknown[]) { return targetMutationAdmission.ordinary(()=>Reflect.apply(original,this,args),disqualifiesPlain,family); }
            : function(this:unknown,...args:unknown[]) { return targetMutationAdmission.ordinary(()=>Reflect.apply(original,this,args),disqualifiesPlain,family); }
        ) as never;
    };
}
