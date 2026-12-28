import { TrackedMutation, targetMutationAdmission } from '@common/management/target-mutation-admission';

import { ChildProcess, spawn, spawnSync } from 'node:child_process';
import { accessSync, constants as fsConstants } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';

import { Injectable, Logger, OnApplicationShutdown } from '@nestjs/common';

import { SidecarTrafficAccumulator } from '../sidecar-traffic/sidecar-traffic.accumulator';
import { type IAutoCertCandidate } from './singbox.autocert';
import {
    DEFAULT_SINGBOX_CONFIG_DIR,
    type ISingboxTlsFiles,
    materializeAnytlsTls,
    materializeNaiveTls,
} from './singbox.certs';
import { buildSingboxConfig, type ISingboxStatsOptions } from './singbox.config';
import { checkTcpPortFree, checkUdpPortFree } from './singbox.port';
import {
    type ISingboxUserCounter,
    querySingboxStats,
    singboxHasV2rayApi,
    singboxStatsListen,
    singboxUserCounters,
    type TSingboxTrafficProtocol,
} from './singbox.stats';
import {
    hasActiveInbounds,
    type ISingboxSidecarConfig,
    type ISingboxCertificateStatus,
    type ISingboxStatus,
    validateListenPort,
    validateNaiveListenPort,
} from './singbox.types';

export const DEFAULT_SINGBOX_BIN = '/usr/local/bin/sing-box';
export const ENV_SINGBOX_BIN = 'SINGBOX_BIN';
export const ENV_SINGBOX_CONFIG_DIR = 'SINGBOX_CONFIG_DIR';

const MAX_LOG_LINES = 500;
const STOP_GRACE_MS = 5_000;
const STOP_FORCE_MS = 2_000;
const RESTART_DELAY_MS = 5_000;
const START_PROBE_MS = 800;
const PINNED_VERSION = '1.14.7';
/** How often a node-discovered (tls.auto) certificate is re-checked for renewals. */
export const ENV_SINGBOX_CERT_RECHECK_MS = 'SINGBOX_CERT_RECHECK_MS';
const DEFAULT_CERT_RECHECK_MS = 6 * 60 * 60 * 1000;

@Injectable()
export class SingboxSupervisorService implements OnApplicationShutdown {
    private readonly logger = new Logger(SingboxSupervisorService.name);

    private child: ChildProcess | null = null;
    private startedAt: number | null = null;
    private configFingerprint = '';
    private lastError = '';
    private lastExit = '';
    private enabled = false;
    private configDir = DEFAULT_SINGBOX_CONFIG_DIR;
    private versionCache: string | undefined;
    private inboundStatus: ISingboxStatus['inbounds'] = {};
    private restartTimer: NodeJS.Timeout | null = null;
    private failStreak = 0;
    private readonly logs: string[] = [];
    private stopping = false;
    private lastConfig: ISingboxSidecarConfig | null = null;
    private certRecheckTimer: NodeJS.Timeout | null = null;
    private readonly traffic = new SidecarTrafficAccumulator();
    /** V2Ray API address of the running sing-box, null when it runs without stats. */
    private statsListen: string | null = null;
    private preparedStatsListen: string | null = null;
    private v2rayApiCache: { binary: string; supported: boolean } | null = null;

    public binaryPath(): string {
        const fromEnv = process.env[ENV_SINGBOX_BIN]?.trim();
        return fromEnv && fromEnv.length > 0 ? fromEnv : DEFAULT_SINGBOX_BIN;
    }

    public binaryFound(): boolean {
        try {
            accessSync(this.binaryPath(), fsConstants.X_OK);
            return true;
        } catch {
            try {
                accessSync(this.binaryPath(), fsConstants.F_OK);
                return true;
            } catch {
                return false;
            }
        }
    }

    public status(): ISingboxStatus {
        const running = this.isRunning();
        return {
            supported: process.platform === 'linux',
            enabled: this.enabled,
            running,
            pid: running && this.child?.pid ? this.child.pid : 0,
            uptime:
                running && this.startedAt ? Math.floor((Date.now() - this.startedAt) / 1000) : 0,
            binary: this.binaryPath(),
            binaryFound: this.binaryFound(),
            version: this.versionCache ?? this.readVersion(),
            egress: 'direct',
            inbounds: this.inboundStatus,
            error: this.lastError || undefined,
            lastExit: !running && this.lastExit ? this.lastExit : undefined,
            logs: this.logs.slice(-100),
        };
    }

    public isRunning(): boolean {
        return Boolean(this.child?.pid) && this.child?.exitCode === null;
    }

    /**
     * Per-user AnyTLS / naive bytes, cumulative since the node started (they
     * survive sing-box restarts, see SidecarTrafficAccumulator). Empty when the
     * sing-box binary has no with_v2ray_api build tag.
     */
    public async userTraffic(): Promise<ISingboxUserCounter[]> {
        await this.pollStats();
        return this.traffic.totals().map((entry) => {
            const [protocol, name] = splitTrafficKey(entry.key);
            return { protocol, name, upBytes: entry.upBytes, downBytes: entry.downBytes };
        });
    }

    /** True when the configured sing-box binary was built with with_v2ray_api. */
    public statsSupported(): boolean {
        const binary = this.binaryPath();
        if (this.v2rayApiCache?.binary === binary) {
            return this.v2rayApiCache.supported;
        }
        let supported = false;
        try {
            const result = spawnSync(binary, ['version'], { encoding: 'utf8', timeout: 2_000 });
            supported = singboxHasV2rayApi(`${result.stdout ?? ''}\n${result.stderr ?? ''}`);
        } catch {
            supported = false;
        }
        if (!supported) {
            this.logger.warn(
                `sing-box: ${binary} has no with_v2ray_api build tag, AnyTLS/naive traffic is not counted`,
            );
        }
        this.v2rayApiCache = { binary, supported };
        return supported;
    }

    private async pollStats(): Promise<void> {
        const listen = this.statsListen;
        if (!listen || !this.isRunning()) {
            return;
        }
        const generation = this.traffic.generation;
        try {
            const stats = await querySingboxStats(listen);
            this.traffic.observe(
                singboxUserCounters(stats).map((entry) => ({
                    key: trafficKey(entry.protocol, entry.name),
                    upBytes: entry.upBytes,
                    downBytes: entry.downBytes,
                })),
                generation,
            );
        } catch (error) {
            this.logger.debug(
                `sing-box: stats query failed: ${error instanceof Error ? error.message : String(error)}`,
            );
        }
    }

    @TrackedMutation('async', true,'singbox')
    public async reconcile(config: ISingboxSidecarConfig): Promise<{ error: string | null }> {
        this.clearRestart();
        if(targetMutationAdmission.inCombinedSidecar('singbox')){for(const i of [config.anytls,config.naive])if(i&&(i.tls.auto||i.tls.certificatePath||i.tls.keyPath||!i.tls.certificate||!i.tls.key))throw new Error('FLEET_EXACT_PEM_REQUIRED');if(this.isRunning())await this.stop();}
        this.enabled = config.enabled;
        this.lastConfig = config;
        this.configDir = process.env[ENV_SINGBOX_CONFIG_DIR]?.trim() || DEFAULT_SINGBOX_CONFIG_DIR;

        this.scheduleCertRecheck(config);

        if (!config.enabled || !hasActiveInbounds(config)) {
            await this.stop();
            this.inboundStatus = {};
            this.lastError = '';
            this.failStreak = 0;
            this.configFingerprint = '';
            return { error: null };
        }

        if (process.platform !== 'linux') {
            this.lastError = 'the Remnawave X sing-box integration is only supported on Linux';
            return { error: this.lastError };
        }

        try {
            // While our own sing-box runs, its listeners hold the ports, so a
            // probe would report them as "already in use" on every re-sync.
            // Probe only when nothing of ours is listening.
            let prepared = await this.prepare(config, !this.isRunning());
            if (
                !prepared.error &&
                this.isRunning() &&
                this.configFingerprint !== prepared.fingerprint
            ) {
                await this.stop();
                prepared = await this.prepare(config, true);
            }
            if (prepared.error) {
                this.lastError = prepared.error;
                this.inboundStatus = prepared.inbounds;
                await this.stop();
                return { error: prepared.error };
            }
            this.inboundStatus = prepared.inbounds;

            if (this.isRunning()) {
                this.lastError = prepared.warning ?? '';
                this.failStreak = 0;
                return { error: prepared.warning };
            }

            const startError = await this.start(prepared.configPath);
            if (startError) {
                this.lastError = startError;
                this.scheduleRestart();
                return { error: startError };
            }
            this.configFingerprint = prepared.fingerprint;
            this.lastError = prepared.warning ?? '';
            this.failStreak = 0;
            return { error: prepared.warning };
        } catch (error) {
            const message = error instanceof Error ? error.message : String(error);
            this.lastError = message;
            this.logger.error(this.lastError);
            await this.stop();
            this.scheduleRestart();
            return { error: message };
        }
    }

    @TrackedMutation('async', true)
    public async onApplicationShutdown(): Promise<void> {
        this.enabled=false;this.lastConfig=null;
        this.clearCertRecheck();
        await this.stop();
    }

    /**
     * Renewals (certbot, acme.sh, Caddy) happen without a panel sync, so a
     * node-discovered certificate is looked up again periodically. reconcile
     * restarts sing-box only when the chosen file or its content changed.
     */
    private scheduleCertRecheck(config: ISingboxSidecarConfig): void {
        this.clearCertRecheck();
        if (!config.enabled || (!config.naive?.tls.auto && !config.anytls?.tls.auto)) {
            return;
        }
        const fromEnv = Number(process.env[ENV_SINGBOX_CERT_RECHECK_MS]);
        const every =
            Number.isFinite(fromEnv) && fromEnv >= 1000 ? fromEnv : DEFAULT_CERT_RECHECK_MS;
        this.certRecheckTimer = setInterval(() => {
            if (this.lastConfig === config) {
                void Promise.resolve().then(() => this.reconcile(config)).catch(() => this.logger.warn('Deferred reconciliation refused or failed'));
            }
        }, every);
        this.certRecheckTimer.unref();
    }

    private clearCertRecheck(): void {
        if (this.certRecheckTimer) {
            clearInterval(this.certRecheckTimer);
            this.certRecheckTimer = null;
        }
    }

    private async prepare(
        config: ISingboxSidecarConfig,
        probePorts: boolean,
    ): Promise<{
        error: string | null;
        /** An inbound was left out (auto certificate not found) while the other one still runs. */
        warning: string | null;
        configPath: string;
        fingerprint: string;
        inbounds: ISingboxStatus['inbounds'];
    }> {
        const inbounds: ISingboxStatus['inbounds'] = {};
        await mkdir(this.configDir, { recursive: true, mode: 0o700 });

        let tlsPaths: ISingboxTlsFiles | undefined;
        let naiveTlsPaths: ISingboxTlsFiles | undefined;
        let anytlsWarning: string | null = null;
        let naiveWarning: string | null = null;
        let certFingerprint = '';
        const certFingerprints: string[] = [];
        if (config.anytls) {
            const portError = validateListenPort(config.anytls.listenPort);
            if (portError) {
                inbounds.anytls = {
                    listenPort: config.anytls.listenPort,
                    users: config.anytls.users.length,
                    tls: false,
                    error: portError,
                };
                return {
                    error: portError,
                    warning: null,
                    configPath: '',
                    fingerprint: '',
                    inbounds,
                };
            }
            if (probePorts) {
                await checkTcpPortFree(config.anytls.listenPort, config.anytls.listen);
            }
            const status = {
                listenPort: config.anytls.listenPort,
                users: config.anytls.users.length,
                tls: false,
            };
            try {
                tlsPaths = await materializeAnytlsTls(config.anytls, this.configDir);
            } catch (error) {
                const message = error instanceof Error ? error.message : String(error);
                if (!config.anytls.tls.auto) {
                    throw error;
                }
                inbounds.anytls = { ...status, error: message };
                if (!config.naive) {
                    return {
                        error: message,
                        warning: null,
                        configPath: '',
                        fingerprint: '',
                        inbounds,
                    };
                }
                // No certificate found for AnyTLS auto: keep naive serving and
                // report AnyTLS as down instead of taking both offline.
                anytlsWarning = message;
                inbounds.anytls = { ...status, error: message };
            }
            if (tlsPaths) {
                inbounds.anytls = { ...status, tls: true };
                if (tlsPaths.auto) {
                    inbounds.anytls.certificate = certificateStatus(tlsPaths.auto);
                    certFingerprints.push(tlsFingerprint(tlsPaths.auto));
                }
            }
        }

        if (config.naive) {
            const naive = config.naive;
            const status = {
                listenPort: naive.listenPort,
                network: naive.network,
                users: naive.users.length,
                tls: false,
            };
            const fail = (message: string) => {
                inbounds.naive = { ...status, error: message };
                return { error: message, warning: null, configPath: '', fingerprint: '', inbounds };
            };
            const portError = validateNaiveListenPort(naive.listenPort);
            if (portError) {
                return fail(portError);
            }
            if (
                config.anytls &&
                !anytlsWarning &&
                config.anytls.listenPort === naive.listenPort &&
                naive.network !== 'udp'
            ) {
                return fail(`TCP port ${naive.listenPort} is already used by the AnyTLS inbound`);
            }
            try {
                if (probePorts && naive.network !== 'udp') {
                    await checkTcpPortFree(naive.listenPort, naive.listen);
                }
                if (probePorts && naive.network !== 'tcp') {
                    await checkUdpPortFree(naive.listenPort, naive.listen);
                }
            } catch (error) {
                return fail(error instanceof Error ? error.message : String(error));
            }
            try {
                naiveTlsPaths = await materializeNaiveTls(naive, this.configDir);
            } catch (error) {
                const message = error instanceof Error ? error.message : String(error);
                if (!naive.tls.auto || !config.anytls) {
                    return fail(message);
                }
                // No certificate found for naive: keep AnyTLS serving and
                // report naive as down instead of taking both offline.
                naiveWarning = message;
                inbounds.naive = { ...status, error: message };
            }
            if (naiveTlsPaths) {
                inbounds.naive = { ...status, tls: true };
                if (naiveTlsPaths.auto) {
                    const auto = naiveTlsPaths.auto;
                    inbounds.naive.certificate = certificateStatus(auto);
                    certFingerprints.push(tlsFingerprint(auto));
                }
            }
        }

        certFingerprint = certFingerprints.join('|');
        const warnings = [anytlsWarning, naiveWarning].filter((item): item is string =>
            Boolean(item),
        );
        const effective = {
            ...config,
            anytls: anytlsWarning ? null : config.anytls,
            naive: naiveWarning ? null : config.naive,
        };
        if (warnings.length > 0 && !hasActiveInbounds(effective)) {
            // Every inbound was left out for a missing auto certificate.
            return {
                error: warnings.join('; '),
                warning: null,
                configPath: '',
                fingerprint: '',
                inbounds,
            };
        }
        const stats = await this.statsOptions(probePorts);
        const built = buildSingboxConfig(effective, tlsPaths, naiveTlsPaths, stats);
        this.preparedStatsListen = stats && built.config.experimental ? stats.listen : null;
        if (built.error) {
            if (inbounds.anytls) {
                inbounds.anytls.error = built.error;
            }
            if (inbounds.naive) {
                inbounds.naive.error = built.error;
            }
            return { error: built.error, warning: null, configPath: '', fingerprint: '', inbounds };
        }

        const configPath = path.join(this.configDir, 'config.json');
        const serialized = `${JSON.stringify(built.config, null, 2)}\n`;
        await writeFile(configPath, serialized, { mode: 0o600 });
        return {
            error: null,
            warning: warnings.length > 0 ? warnings.join('; ') : null,
            configPath,
            // A renewed certificate under the same path still restarts sing-box.
            fingerprint: certFingerprint ? `${serialized}#cert ${certFingerprint}\n` : serialized,
            inbounds,
        };
    }

    /**
     * The V2Ray API listens on loopback only. When the port is taken by
     * something else, sing-box still starts, just without per-user stats.
     */
    private async statsOptions(probePorts: boolean): Promise<ISingboxStatsOptions | undefined> {
        if (!this.statsSupported()) {
            return undefined;
        }
        const listen = singboxStatsListen();
        if (probePorts) {
            const port = Number(listen.split(':')[1]);
            try {
                await checkTcpPortFree(port, '127.0.0.1');
            } catch (error) {
                this.logger.warn(
                    `sing-box: stats API ${listen} unavailable (${
                        error instanceof Error ? error.message : String(error)
                    }), AnyTLS/naive traffic is not counted`,
                );
                return undefined;
            }
        } else if (this.isRunning() && !this.statsListen) {
            // Keep the running process' choice so an unchanged config is not restarted.
            return undefined;
        }
        return { listen };
    }

    @TrackedMutation('async', true,'singbox')
    private async start(configPath: string): Promise<string | null> {
        const bin = this.binaryPath();
        if (!this.binaryFound()) {
            const message = `sing-box: official binary not found at ${bin}`;
            this.logger.warn(message);
            return message;
        }

        this.stopping = false;
        const child = spawn(bin, ['run', '-c', configPath, '-D', this.configDir], {
            stdio: ['ignore', 'pipe', 'pipe'],
            detached: false,
        });
        this.child = child;
        this.startedAt = Date.now();
        this.lastExit = '';
        this.statsListen = this.preparedStatsListen;

        child.stdout?.on('data', (buf: Buffer) => this.capture(buf));
        child.stderr?.on('data', (buf: Buffer) => this.capture(buf));
        child.on('error', (error) => {
            targetMutationAdmission.noteRuntimeInvalidation();
            this.lastError = `sing-box: starting sidecar: ${error.message}`;
            this.logger.error(this.lastError);
        });

        let ready=false;
        const earlyExit = this.waitForExit(child, START_PROBE_MS);
        child.on('exit', (code, signal) => {
            targetMutationAdmission.noteSidecarExit('singbox',child);
            // Its in-memory counters are gone; keep what it had counted.
            this.traffic.newGeneration();
            if (this.child === child) {
                this.child = null;
                this.startedAt = null;
                this.statsListen = null;
                this.lastExit = signal ? `signal ${signal}` : `exit ${code ?? '?'}`;
                if (!this.stopping) {
                    this.logger.warn(`sing-box: sidecar exited (${this.lastExit})`);
                    if(ready&&this.enabled&&this.lastConfig){this.configFingerprint='';this.scheduleRestart();}
                }
            }
        });

        const exited = await earlyExit;
        if (exited) {
            const hint = this.lastExit || 'exit ?';
            const logHint = this.logs.length > 0 ? `: ${this.logs[this.logs.length - 1]}` : '';
            const message = `sing-box: sidecar failed to start (${hint})${logHint}`;
            this.logger.error(message);
            return message;
        }

        ready=true;
        this.versionCache = this.readVersion();
        this.logger.log(
            `sing-box: sidecar started (${bin}, ${this.versionCache ?? PINNED_VERSION})`,
        );
        return null;
    }

    private readVersion(): string | undefined {
        try {
            const result = spawnSync(this.binaryPath(), ['version'], {
                encoding: 'utf8',
                timeout: 2_000,
            });
            const text = `${result.stdout ?? ''}\n${result.stderr ?? ''}`;
            const match = text.match(/sing-box version\s+(\S+)/i);
            return match?.[1] ?? this.versionCache;
        } catch {
            return this.versionCache;
        }
    }

    @TrackedMutation('async', true,'singbox')
    private async stop(): Promise<void> {
        this.clearRestart();
        const child = this.child;
        if (!child?.pid || child.exitCode !== null) {
            this.child = null;
            return;
        }
        // Last reading before the counters disappear with the process.
        this.stopping = true;
        await this.pollStats();
        if(child.exitCode!==null||child.signalCode!==null||this.child!==child){this.clearRestart();this.stopping=false;return;}
        const pid = child.pid;
        targetMutationAdmission.expectSidecarExit('singbox',child);
        const exited = new Promise<void>((resolve) => {
            const done = () => resolve();
            child.once('exit', done);
        });
        try {
            process.kill(pid, 'SIGTERM');
        } catch {
            if(targetMutationAdmission.inCombinedSidecar('singbox'))throw new Error('FLEET_SIDECAR_STOP_UNCERTAIN');
            this.child = null;
            return;
        }
        const timedOut = await this.wait(exited, STOP_GRACE_MS);
        if (timedOut) {
            try {
                process.kill(pid, 'SIGKILL');
            } catch {
                // already gone
            }
            await this.wait(exited, STOP_FORCE_MS);
        }
        if(targetMutationAdmission.inCombinedSidecar('singbox')&&child.exitCode===null&&child.signalCode===null)throw new Error('FLEET_SIDECAR_STOP_UNCERTAIN');
        this.child = null;
        this.startedAt = null;
        this.stopping = false;
    }

    private scheduleRestart(): void {
        this.clearRestart();
        const config = this.lastConfig;
        if (!config||!config.enabled||!this.enabled||!hasActiveInbounds(config)) {
            return;
        }
        this.failStreak += 1;
        const delay = RESTART_DELAY_MS * Math.min(this.failStreak, 6);
        this.restartTimer = setTimeout(() => {
            this.restartTimer=null;if(!this.enabled||this.lastConfig!==config||this.stopping)return;
            void Promise.resolve().then(() => {if(this.enabled&&this.lastConfig===config&&!this.stopping)return this.reconcile(config);}).catch(() => this.logger.warn('Deferred reconciliation refused or failed'));
        }, delay);
        this.restartTimer.unref();
    }

    private clearRestart(): void {
        if (this.restartTimer) {
            clearTimeout(this.restartTimer);
            this.restartTimer = null;
        }
    }

    private capture(buf: Buffer): void {
        for (const line of buf.toString('utf8').split('\n')) {
            const trimmed = line.trim();
            if (!trimmed) {
                continue;
            }
            this.logs.push(trimmed);
            if (this.logs.length > MAX_LOG_LINES) {
                this.logs.splice(0, this.logs.length - MAX_LOG_LINES);
            }
            this.logger.log(`sing-box | ${trimmed}`);
        }
    }

    private waitForExit(child: ChildProcess, ms: number): Promise<boolean> {
        return new Promise((resolve) => {
            let settled = false;
            const done = (exited: boolean) => {
                if (settled) {
                    return;
                }
                settled = true;
                resolve(exited);
            };
            child.once('exit', () => done(true));
            setTimeout(() => done(false), ms).unref();
        });
    }

    private async wait(promise: Promise<void>, ms: number): Promise<boolean> {
        let timer: NodeJS.Timeout | undefined;
        const timeout = new Promise<boolean>((resolve) => {
            timer = setTimeout(() => resolve(true), ms);
        });
        const result = await Promise.race([promise.then(() => false), timeout]);
        if (timer) {
            clearTimeout(timer);
        }
        return result;
    }
}

function trafficKey(protocol: TSingboxTrafficProtocol, name: string): string {
    return `${protocol}\u0000${name}`;
}

function splitTrafficKey(key: string): [TSingboxTrafficProtocol, string] {
    const index = key.indexOf('\u0000');
    const protocol = key.slice(0, index) === 'anytls' ? 'anytls' : 'naive';
    return [protocol, key.slice(index + 1)];
}

function certificateStatus(auto: IAutoCertCandidate): ISingboxCertificateStatus {
    return {
        source: 'auto',
        certificatePath: auto.certificatePath,
        keyPath: auto.keyPath,
        domain: auto.domain,
        wildcard: auto.wildcard,
        selectedBy: auto.selectedBy,
        notAfter: auto.notAfter,
        subject: auto.subject,
        issuer: auto.issuer,
    };
}

/** Changes when the chosen file or its content changes, so sing-box restarts on renewal. */
function tlsFingerprint(auto: IAutoCertCandidate): string {
    return `${auto.certificatePath}:${auto.keyPath}:${auto.fingerprint}`;
}
