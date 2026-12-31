import { randomBytes } from 'node:crypto';
import { CombinedRuntimeExecutor } from '@common/management/combined-runtime-executor';
import type { CombinedChallenge,CombinedReceipt } from '@common/management/combined-runtime-receipt';
import { MixedGenerationExecutor,type MixedApplyPort } from '@common/management/mixed-generation-executor';
import type { MixedRuntimeChallenge, MixedRuntimeReceipt } from '@common/management/mixed-runtime-receipt';
import { realpath } from 'node:fs/promises';
import { RecoveryLease, targetMutationAdmission } from '@common/management/target-mutation-admission';
import { PlainAppliedReceipt, PlainRecoveryChallenge, ExpectedVlessInbound, validateChallenge, checkReceipt, digest, jsonWire } from '@common/management/plain-vless-recovery';
import { readPlainCoreIncarnation, requireCoreStopped, sameCore, verifyEveryInbound } from '@common/management/plain-core-incarnation';
import { TrackedMutation } from '@common/management/target-mutation-admission';

import ems from 'enhanced-ms';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import pRetry, { AbortError } from 'p-retry';

import { Injectable, Logger, OnApplicationBootstrap } from '@nestjs/common';
import { CommandBus, QueryBus } from '@nestjs/cqrs';

import { XtlsApi } from '@remnawave/xtls-sdk';
import { InjectXtls } from '@remnawave/xtls-sdk-nestjs';

import { TypedConfigService } from '@common/config/app-config';
import { ok, TResult } from '@common/types';
import { generateApiConfig } from '@common/utils/generate-api-config';
import { getSystemInfo, getSystemStats } from '@common/utils/get-system-stats';
import { StartXrayCommand } from '@libs/contracts/commands';
import { KNOWN_ERRORS } from '@libs/contracts/constants';

import { IntegrationsService } from '@integration-modules/integrations.service';

import { ResetPluginsCommand } from '../_plugin/commands/reset-plugins/reset-plugins.command';
import { RunPostStartCommand } from '../_plugin/commands/run-post-start/run-post-start.command';
import { RunPreStartCommand } from '../_plugin/commands/run-pre-start/run-pre-start.command';
import { GetTorrentBlockerStateQuery } from '../_plugin/queries/get-torrent-blocker-state';
import { InternalService } from '../internal/internal.service';
import { GetInterfaceStatsQuery } from '../network-stats/queries/get-interface-stats/get-interface-stats.query';
import { CoreLoaderService } from './core-loader.service';
import { GeodataService } from './geodata.service';
import {
    GetNodeHealthCheckResponseModel,
    StartXrayResponseModel,
    StopXrayResponseModel,
} from './models';
import { XrayProcessService } from './xray-process.service';

const XRAY_LOG_FILE = '/var/log/xray/current' as const;
const execFileAsync = promisify(execFile);

class XrayProcessDownError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'XrayProcessDownError';
    }
}

@Injectable()
export class XrayService implements OnApplicationBootstrap {
    private readonly logger = new Logger(XrayService.name);
    private readonly disableHashedSetCheck: boolean;
    private readonly internal: {
        socketPath: string;
        token: string;
        xtlsApiSocketPath: string;
    };

    private readonly xrayPath: string;

    private xrayVersion: null | string = null;
    private isXrayOnline: boolean = false;
    private isXrayStartedProccesing: boolean = false;
    private nodeVersion: string = '0.0.0';
    private readonly plainNodeIncarnation=randomBytes(32).toString('hex');
    private plainRecoveryRecord:{lease:RecoveryLease;receipt:PlainAppliedReceipt;expected:ExpectedVlessInbound[]}|null=null;
    private readonly mixedGeneration: MixedGenerationExecutor;
    private readonly combinedXray: MixedGenerationExecutor;
    private readonly combinedGeneration: CombinedRuntimeExecutor;
    constructor(
        @InjectXtls() private readonly xtlsSdk: XtlsApi,
        private readonly xrayProcess: XrayProcessService,
        private readonly geodataService: GeodataService,
        private readonly coreLoaderService: CoreLoaderService,
        private readonly integrations: IntegrationsService,
        private readonly internalService: InternalService,
        private readonly configService: TypedConfigService,
        private readonly queryBus: QueryBus,
        private readonly commandBus: CommandBus,
    ) {
        this.internal = {
            socketPath: this.configService.getOrThrow('INTERNAL_SOCKET_PATH'),
            token: this.configService.getOrThrow('INTERNAL_REST_TOKEN'),
            xtlsApiSocketPath: this.configService.getOrThrow('XTLS_API_SOCKET_PATH'),
        };

        this.xrayPath = '/usr/local/bin/rw-core';
        this.xrayVersion = null;

        this.isXrayStartedProccesing = false;
        this.disableHashedSetCheck = this.configService.getOrThrow('DISABLE_HASHED_SET_CHECK');
        const mixedPort:MixedApplyPort = {
            sdk: this.xtlsSdk,
            assertScope: () => { if(this.plainRecoveryRecord || this.isXrayStartedProccesing) throw new Error('MIXED_APPLY_REFUSED'); },
            assertEngine: async () => { if(await realpath('/usr/local/bin/rw-core') !== '/usr/local/bin/xray' || await this.xrayProcess.getCoreVersion() !== '26.11.9') throw new Error('MIXED_APPLY_REFUSED'); },
            status: () => this.xrayProcess.getStatus(),
            core: () => readPlainCoreIncarnation(this.xrayProcess),
            build: body => generateApiConfig({ config:body.xrayConfig,torrentBlockerState:{enabled:false,includeRuleTags:new Set<string>(),rulePosition:0},internal:this.internal }),
            stop: async () => { await this.xrayProcess.stop(); },
            install: (body, config) => this.internalService.extractUsersFromConfig(body.internals.hashes,config),
            arm: (lease, expected) => this.internalService.armPlainServeWitness(lease,expected),
            start: async () => { await this.xrayProcess.start(); },
            ready: async () => (await this.getXrayInternalStatus()).isStarted,
            finish: (lease, expected) => this.internalService.finishPlainServeWitness(lease,expected),
            effectiveConfig: () => this.internalService.getXrayConfig(),
            identity: () => ({nodeVersion:this.nodeVersion,nodeIncarnation:this.plainNodeIncarnation}),
            begin: () => { this.isXrayStartedProccesing=true;this.isXrayOnline=false; },
            end: receipt => { this.isXrayStartedProccesing=false;if(receipt){this.isXrayOnline=true;this.xrayVersion=receipt.coreVersion;} },
        };
        this.mixedGeneration=new MixedGenerationExecutor({...mixedPort,assertScope:()=>{mixedPort.assertScope();if(this.combinedXray?.hasRecord())throw Error('MIXED_APPLY_REFUSED');}});
        this.combinedXray=new MixedGenerationExecutor({...mixedPort,assertScope:()=>{mixedPort.assertScope();if(this.mixedGeneration.hasRecord())throw Error('COMBINED_APPLY_REFUSED');}},true);
        this.combinedGeneration=new CombinedRuntimeExecutor(this.combinedXray,lease=>this.integrations.qualifiedCombinedPorts(lease));
    }

    @TrackedMutation('async')
    async onApplicationBootstrap() {
        try {
            await this.refreshXrayVersion();
            this.nodeVersion = __RWNODE_VERSION__ ?? '0.0.0';

            if (!this.xrayProcess.isControlAvailable()) {
                this.logger.error('s6 xray control socket not found, exiting...');
                process.exit(1);
            }
        } catch (error: unknown) {
            this.logger.error(`Error in Application Bootstrap: ${error}`);
        }

        this.isXrayOnline = false;
    }

    /** Private staged recovery path. No controller/transport registers it.
     * Caller MUST hold exact root-qualified scoped lease and DB challenge;
     * plain virgin-process admission rejects plugin/sidecar/dynamic writers.
     * The lease intentionally remains held on success or any uncertainty.
     */
    public async recoverPlainVless(lease:RecoveryLease,body:StartXrayCommand.Request,challenge:PlainRecoveryChallenge):Promise<PlainAppliedReceipt>{
        return this.applyPlainVlessGeneration(lease,body,challenge,null);
    }

    /** New generation under the exact existing exclusive lease. Verify prior
     * live incarnation/users/config before stop; no duplicate or rollback. */
    public async reconcilePlainVless(lease:RecoveryLease,body:StartXrayCommand.Request,challenge:PlainRecoveryChallenge,prior:PlainAppliedReceipt):Promise<PlainAppliedReceipt>{
        return this.applyPlainVlessGeneration(lease,body,challenge,prior);
    }

    private async applyPlainVlessGeneration(lease:RecoveryLease,body:StartXrayCommand.Request,challenge:PlainRecoveryChallenge,prior:PlainAppliedReceipt|null):Promise<PlainAppliedReceipt>{
        return targetMutationAdmission.runExclusive(lease,async()=>{
            targetMutationAdmission.assertPlainRecovery(lease);
            if(lease.operationId!==challenge.operationId||this.isXrayStartedProccesing||this.mixedGeneration.hasRecord()||this.combinedXray.hasRecord())throw new Error('PLAIN_RECOVERY_REFUSED');
            if(prior===null){if(this.plainRecoveryRecord)throw new Error('PLAIN_RECOVERY_REFUSED');}
            else {
                if(prior.operationId!==challenge.operationId||prior.nodeUuid!==challenge.nodeUuid||
                    prior.nonce===challenge.nonce||BigInt(challenge.generation)<=BigInt(prior.generation))throw new Error('PLAIN_RECOVERY_GENERATION_REFUSED');
                await this.verifyPlainVlessRecord(lease,prior);
            }
            // Clone exact wire data so no reference mutation can affect the
            // configuration served during bootstrap or the expected manifest.
            const wire=jsonWire(body) as StartXrayCommand.Request;
            const expected=validateChallenge(wire,challenge);
            if(await realpath('/usr/local/bin/rw-core')!=='/usr/local/bin/xray'||await this.xrayProcess.getCoreVersion()!=='26.11.9')throw new Error('PLAIN_RECOVERY_REFUSED');
            const beforeStatus=await this.xrayProcess.getStatus();
            const before=beforeStatus.up?await readPlainCoreIncarnation(this.xrayProcess):null;
            if(!before)requireCoreStopped(beforeStatus);
            this.isXrayStartedProccesing=true;this.isXrayOnline=false;
            try{
                // No stock hashed-set shortcut, no plugin pre/post callbacks,
                // no sidecar or custom core/geodata reconciliation in this
                // specifically admitted virgin, classic-VLESS-only scope.
                await this.xrayProcess.stop();requireCoreStopped(await this.xrayProcess.getStatus());
                const fullConfig=generateApiConfig({config:wire.xrayConfig,torrentBlockerState:{enabled:false,includeRuleTags:new Set<string>(),rulePosition:0},internal:this.internal});
                await this.internalService.extractUsersFromConfig(wire.internals.hashes,fullConfig);
                const effectiveConfigDigest=digest(jsonWire(fullConfig));
                this.internalService.armPlainServeWitness(lease,effectiveConfigDigest);
                await this.xrayProcess.start();
                if(!(await this.getXrayInternalStatus()).isStarted)throw new Error('PLAIN_RECOVERY_CORE_UNREADY');
                const core=await readPlainCoreIncarnation(this.xrayProcess);
                if(before&&sameCore(before,core))throw new Error('PLAIN_RECOVERY_OLD_CORE');
                await verifyEveryInbound(expected,tag=>this.xtlsSdk.handler.getInboundUsers(tag));
                if(!(await this.xtlsSdk.stats.getSysStats()).isOk||!sameCore(core,await readPlainCoreIncarnation(this.xrayProcess)))throw new Error('PLAIN_RECOVERY_CORE_CHANGED');
                const servedReads=this.internalService.finishPlainServeWitness(lease,effectiveConfigDigest);
                targetMutationAdmission.assertPlainRecovery(lease);
                const receipt=Object.freeze({...challenge,effectiveConfigDigest,usersDigest:digest(expected),...core,nodeVersion:this.nodeVersion,nodeIncarnation:this.plainNodeIncarnation,servedReads});
                checkReceipt(wire,challenge,receipt);
                this.plainRecoveryRecord={lease,receipt,expected};this.isXrayOnline=true;this.xrayVersion=core.coreVersion;
                return receipt;
            }finally{this.isXrayStartedProccesing=false;}
        });
    }

    /** Repeat real runtime verification while the exact private lease remains
     * held. No release method or route write follows from this observation. */
    public async recheckPlainVless(lease:RecoveryLease,receipt:PlainAppliedReceipt):Promise<PlainAppliedReceipt>{
        return targetMutationAdmission.runExclusive(lease,()=>this.verifyPlainVlessRecord(lease,receipt));
    }

    private async verifyPlainVlessRecord(lease:RecoveryLease,receipt:PlainAppliedReceipt):Promise<PlainAppliedReceipt>{
            targetMutationAdmission.assertPlainRecovery(lease);const r=this.plainRecoveryRecord;
            if(!r||r.lease!==lease||digest(r.receipt)!==digest(receipt)||r.receipt.nodeIncarnation!==this.plainNodeIncarnation)throw new Error('PLAIN_RECOVERY_RECEIPT_REFUSED');
            const core=await readPlainCoreIncarnation(this.xrayProcess);
            if(!sameCore(core,r.receipt)||digest(jsonWire(await this.internalService.getXrayConfig()))!==r.receipt.effectiveConfigDigest)throw new Error('PLAIN_RECOVERY_CORE_CHANGED');
            await verifyEveryInbound(r.expected,tag=>this.xtlsSdk.handler.getInboundUsers(tag));
            if(!(await this.xtlsSdk.stats.getSysStats()).isOk||!sameCore(core,await readPlainCoreIncarnation(this.xrayProcess)))throw new Error('PLAIN_RECOVERY_CORE_CHANGED');
            targetMutationAdmission.assertPlainRecovery(lease);return r.receipt;
    }

    /** Version 2 private Xray-only recovery. No public controller registers
     * these methods; combined sidecar, backend and transport gates remain closed. */
    public applyMixedGeneration(lease: RecoveryLease, body: StartXrayCommand.Request,
        challenge: MixedRuntimeChallenge, previous: MixedRuntimeReceipt|null): Promise<MixedRuntimeReceipt> {
        return this.mixedGeneration.apply(lease,body,challenge,previous);
    }

    public recheckMixedGeneration(lease: RecoveryLease, receipt: MixedRuntimeReceipt): Promise<MixedRuntimeReceipt> {
        return this.mixedGeneration.recheck(lease,receipt);
    }

    /** Separate combined scope; no V1/V2 controller can call this method. */
    public applyCombinedGeneration(lease:RecoveryLease,body:StartXrayCommand.Request,sidecars:unknown,challenge:CombinedChallenge,prior:CombinedReceipt|null):Promise<CombinedReceipt>{
        return this.combinedGeneration.apply(lease,body,sidecars,challenge,prior);
    }
    public recheckCombinedGeneration(lease:RecoveryLease,receipt:CombinedReceipt):Promise<CombinedReceipt>{return this.combinedGeneration.recheck(lease,receipt);}

    @TrackedMutation('async', true)
    public async startXray(
        body: StartXrayCommand.Request,
        ip: string,
    ): Promise<TResult<StartXrayResponseModel>> {
        const interfaceStats = await this.queryBus.execute(new GetInterfaceStatsQuery());
        const tm = performance.now();
        const system = {
            info: getSystemInfo(),
            stats: await getSystemStats(),
            interface: interfaceStats,
        };

        if (this.isXrayStartedProccesing) {
            this.logger.warn('Request already in progress');
            return ok(
                new StartXrayResponseModel(
                    false,
                    this.xrayVersion,
                    'Request already in progress',
                    {
                        version: this.nodeVersion,
                    },
                    system,
                ),
            );
        }

        this.isXrayStartedProccesing = true;

        let sidecarError: null | string = null;

        try {
            // Sidecars (sing-box, mita, qWDTT, AWG, olcRTC) are optional extras: a
            // failed sync is logged and reported in the node status, but Xray
            // itself is always started / reconfigured.
            sidecarError = await this.syncIntegrations(body);

            if (this.isXrayOnline && !this.disableHashedSetCheck && !body.internals.forceRestart) {
                const { isOk } = await this.xtlsSdk.stats.getSysStats();

                let shouldRestart = false;

                if (isOk) {
                    shouldRestart = this.internalService.isNeedRestartCore(body.internals.hashes);
                } else {
                    this.isXrayOnline = false;
                    shouldRestart = true;

                    this.logger.warn(`Xray Core health check failed, restarting...`);
                }

                if (!shouldRestart) {
                    return ok(
                        new StartXrayResponseModel(
                            true,
                            this.xrayVersion,
                            sidecarError,
                            {
                                version: this.nodeVersion,
                            },
                            system,
                        ),
                    );
                }
            }

            if (body.internals.forceRestart) {
                this.logger.warn('Force restart requested');
            }

            const tblockerState = await this.queryBus.execute(new GetTorrentBlockerStateQuery());

            const fullConfig = generateApiConfig({
                config: body.xrayConfig,
                torrentBlockerState: tblockerState,
                internal: this.internal,
            });

            await this.internalService.extractUsersFromConfig(body.internals.hashes, fullConfig);

            await this.coreLoaderService.prepare(fullConfig.geodata);
            await this.geodataService.prepare(fullConfig.geodata);

            const xrayProcess = await this.restartXrayProcess();

            if (xrayProcess.error) {
                this.logger.error(`Failed to (re)start Xray process via s6: ${xrayProcess.error}`);

                return ok(
                    new StartXrayResponseModel(
                        false,
                        null,
                        this.withSidecarError(xrayProcess.error, sidecarError),
                        { version: this.nodeVersion },
                        system,
                    ),
                );
            }

            const { isStarted, error: startError } = await this.getXrayInternalStatus();

            if (!isStarted) {
                this.isXrayOnline = false;

                this.logger.error(`Xray Core v${this.xrayVersion} failed to start.`, {
                    timestamp: new Date().toISOString(),
                    ...KNOWN_ERRORS.XRAY_FAILED_TO_START,
                });

                const tail = await this.dumpTailBlock(XRAY_LOG_FILE, 5);
                const logReason = tail.at(-1)?.trim().slice(0, 500);

                return ok(
                    new StartXrayResponseModel(
                        isStarted,
                        this.xrayVersion,
                        this.withSidecarError(
                            logReason ? `${startError} · ${logReason}` : startError,
                            sidecarError,
                        ),
                        {
                            version: this.nodeVersion,
                        },
                        system,
                    ),
                );
            }

            this.isXrayOnline = true;

            await this.refreshXrayVersion();

            this.logger.log(`✔ XRay Core v${this.xrayVersion} is up and running.`);

            await this.commandBus.execute(new RunPostStartCommand(body.internals.metadata));

            return ok(
                new StartXrayResponseModel(
                    isStarted,
                    this.xrayVersion,
                    sidecarError,
                    {
                        version: this.nodeVersion,
                    },
                    system,
                ),
            );
        } catch (error) {
            let errorMessage = null;
            if (error instanceof Error) {
                errorMessage = error.message;
            }

            this.logger.error(`Failed to start Xray: ${errorMessage}`);

            return ok(
                new StartXrayResponseModel(
                    false,
                    null,
                    this.withSidecarError(errorMessage, sidecarError),
                    {
                        version: this.nodeVersion,
                    },
                    system,
                ),
            );
        } finally {
            this.logger.log(
                `Attempt to start XTLS took: ${ems(performance.now() - tm, {
                    extends: 'short',
                    includeMs: true,
                })} (IP: ${ip})`,
            );

            this.isXrayStartedProccesing = false;
        }
    }

    /**
     * Runs every enabled sidecar sync. Never throws and never blocks Xray: the
     * returned text (or null) is reported in the node status next to a started
     * Xray, so the panel keeps the node connected and shows the sidecar error.
     */
    private async syncIntegrations(body: StartXrayCommand.Request): Promise<null | string> {
        try {
            const result = await this.integrations.sync(
                body.internals.integrations,
                body.internals.metadata,
            );

            if (!result.error) {
                return null;
            }

            this.logger.error('Sidecar sync failed, continuing with Xray: ' + result.error);

            return 'sidecar sync failed: ' + result.error;
        } catch (error) {
            const message = error instanceof Error ? error.message : String(error);

            this.logger.error('Sidecar sync threw, continuing with Xray: ' + message);

            return 'sidecar sync failed: ' + message;
        }
    }

    private withSidecarError(error: null | string, sidecarError: null | string): null | string {
        if (!sidecarError) {
            return error;
        }

        return error ? error + '; ' + sidecarError : sidecarError;
    }

    @TrackedMutation('async', true)
    public async stopXray(args: {
        withPluginCleanup?: boolean;
        withOnlineCheck?: boolean;
    }): Promise<TResult<StopXrayResponseModel>> {
        const { withPluginCleanup = false, withOnlineCheck = false } = args;
        try {
            if (withPluginCleanup) {
                await this.commandBus.execute(new ResetPluginsCommand());
            }

            if (withOnlineCheck && !this.isXrayOnline) {
                return ok(new StopXrayResponseModel(true));
            }

            await this.killAllXrayProcesses();
            await this.integrations.stop();

            this.isXrayOnline = false;
            this.internalService.cleanup();

            return ok(new StopXrayResponseModel(true));
        } catch (error) {
            this.logger.error(`Failed to stop Xray Process: ${error}`);
            return ok(new StopXrayResponseModel(false));
        }
    }

    public async getNodeHealthCheck(): Promise<TResult<GetNodeHealthCheckResponseModel>> {
        try {
            return ok(
                new GetNodeHealthCheckResponseModel(
                    true,
                    this.isXrayOnline,
                    this.xrayVersion,
                    this.nodeVersion,
                ),
            );
        } catch (error) {
            this.logger.error(`Failed to get node health check: ${error}`);

            return ok(new GetNodeHealthCheckResponseModel(false, false, null, this.nodeVersion));
        }
    }

    @TrackedMutation('async', true)
    public async killAllXrayProcesses(): Promise<void> {
        try {
            await this.xrayProcess.stop();

            this.logger.log('s6: Xray process stopped.');
        } catch (error) {
            this.logger.log(`s6: Failed to stop Xray process. Error: ${error}`);
        }
    }

    private async refreshXrayVersion(): Promise<void> {
        const version = await this.xrayProcess.getCoreVersion();

        if (version) {
            this.xrayVersion = version;
        }
    }

    public getXrayInfo(): {
        version: string | null;
        path: string;
    } {
        return {
            version: this.xrayVersion,
            path: this.xrayPath,
        };
    }

    private async getXrayInternalStatus(): Promise<{
        isStarted: boolean;
        error: string | null;
    }> {
        const tm = performance.now();

        const startedPid = (await this.xrayProcess.getStatus()).pid;

        try {
            await pRetry(
                async () => {
                    const { isOk, message } = await this.xtlsSdk.stats.getSysStats();
                    if (isOk) {
                        return;
                    }

                    const status = await this.xrayProcess.getStatus();

                    if (!status.up || (startedPid !== null && status.pid !== startedPid)) {
                        throw new AbortError(
                            new XrayProcessDownError(
                                `Xray Core process is not running anymore (s6: ${await this.xrayProcess.getStatusLine()})`,
                            ),
                        );
                    }

                    throw new Error(message);
                },
                {
                    retries: 30,
                    minTimeout: 100,
                    maxTimeout: 2000,
                    factor: 1.5,
                    onFailedAttempt: (context) => {
                        this.logger.warn(
                            `▸ XRay Core status check, ${context.attemptNumber}/${context.attemptNumber + context.retriesLeft} · elapsed ${ems(
                                performance.now() - tm,
                                {
                                    extends: 'short',
                                    includeMs: true,
                                },
                            )} · retrying in ${context.retryDelay}ms`,
                        );
                    },
                },
            );

            return { isStarted: true, error: null };
        } catch (error) {
            this.logger.error(`Failed to get Xray internal status: ${error}`);

            return {
                isStarted: false,
                error:
                    error instanceof XrayProcessDownError
                        ? error.message
                        : 'Xray Core did not become ready in time',
            };
        }
    }

    private async restartXrayProcess(): Promise<{
        error: string | null;
    }> {
        try {
            await this.xrayProcess.stop();

            await this.commandBus.execute(new RunPreStartCommand());

            await this.xrayProcess.start();

            return { error: null };
        } catch (error) {
            return {
                error: error instanceof Error ? error.message : 'Unknown error',
            };
        }
    }

    public async tailLogLines(path: string, n = 10): Promise<string[]> {
        try {
            const { stdout } = await execFileAsync('tail', ['-n', String(n), path]);
            return stdout.split('\n').filter(Boolean);
        } catch {
            return [];
        }
    }

    private async dumpTailBlock(path: string, lines: number): Promise<string[]> {
        const tail = await this.tailLogLines(path, lines);
        if (tail.length === 0) return tail;

        this.logger.error(
            [
                'Xray Core Log Tail',
                `${'─'.repeat(8)} ${path} (${tail.length} lines) ${'─'.repeat(8)}`,
                ...tail.map((l) => `│ ${l}`),
            ].join('\n'),
        );

        return tail;
    }
}
