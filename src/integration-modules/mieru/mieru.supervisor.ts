import { TrackedMutation, targetMutationAdmission } from '@common/management/target-mutation-admission';

import { ChildProcess, execFile, spawn, spawnSync } from 'node:child_process';
import { accessSync, constants as fsConstants } from 'node:fs';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';

import { Injectable, Logger, OnApplicationShutdown } from '@nestjs/common';

import { SidecarTrafficAccumulator } from '../sidecar-traffic/sidecar-traffic.accumulator';
import { buildMitaServerConfig } from './mieru.config';
import { type IMieruUserCounter, MITA_METRICS_DUMP_FILE, parseMitaMetrics } from './mieru.metrics';
import { checkMieruPortFree } from './mieru.port';
import { disabledMieruConfig, type IMieruSidecarConfig, type IMieruStatus } from './mieru.types';

export const DEFAULT_MITA_BIN = '/usr/local/bin/mita';
export const ENV_MITA_BIN = 'MITA_BIN';
export const DEFAULT_MIERU_CONFIG_DIR = '/var/lib/remnawave/mieru';
export const ENV_MIERU_CONFIG_DIR = 'MIERU_CONFIG_DIR';
export const ENV_MITA_METRICS_DUMP_FILE = 'MITA_METRICS_DUMP_FILE';
const METRICS_TIMEOUT_MS = 5_000;

const MAX_LOG_LINES = 500;
const STOP_GRACE_MS = 5_000;
const STOP_FORCE_MS = 2_000;
const RESTART_DELAY_MS = 5_000;
const START_TIMEOUT_MS = 6_000;
const START_POLL_MS = 300;
const PINNED_VERSION = '3.40.0';
const PROXY_FAILED_MARKER = 'Start mita server proxy failed';

@Injectable()
export class MieruSupervisorService implements OnApplicationShutdown {
    private readonly logger = new Logger(MieruSupervisorService.name);

    private child: ChildProcess | null = null;
    private startedAt: number | null = null;
    private configFingerprint = '';
    private lastError = '';
    private lastExit = '';
    private config: IMieruSidecarConfig = disabledMieruConfig();
    private versionCache: string | undefined;
    private restartTimer: NodeJS.Timeout | null = null;
    private failStreak = 0;
    private readonly logs: string[] = [];
    private stopping = false;

    private startLines: string[] | null = null;
    private readonly traffic = new SidecarTrafficAccumulator();

    public get configDir(): string {
        const fromEnv = process.env[ENV_MIERU_CONFIG_DIR]?.trim();
        return fromEnv && fromEnv.length > 0 ? fromEnv : DEFAULT_MIERU_CONFIG_DIR;
    }

    public binaryPath(): string {
        const fromEnv = process.env[ENV_MITA_BIN]?.trim();
        return fromEnv && fromEnv.length > 0 ? fromEnv : DEFAULT_MITA_BIN;
    }

    public binaryFound(): boolean {
        try {
            accessSync(this.binaryPath(), fsConstants.X_OK);
            return true;
        } catch {
            return false;
        }
    }

    public status(): IMieruStatus {
        const running = this.isRunning();
        return {
            supported: process.platform === 'linux',
            enabled: this.config.enabled,
            running,
            pid: running && this.child?.pid ? this.child.pid : 0,
            uptime:
                running && this.startedAt ? Math.floor((Date.now() - this.startedAt) / 1000) : 0,
            binary: this.binaryPath(),
            binaryFound: this.binaryFound(),
            version: this.versionCache ?? this.readVersion(),
            egress: 'direct',
            listenPort: this.config.listenPort,
            transport: this.config.transport,
            users: this.config.users.length,
            error: this.lastError || undefined,
            lastExit: !running && this.lastExit ? this.lastExit : undefined,
            logs: this.logs.slice(-100),
        };
    }

    public isRunning(): boolean {
        return Boolean(this.child?.pid) && this.child?.exitCode === null;
    }

    /**
     * Per-user mieru bytes, cumulative since the node started (they survive
     * mita restarts, see SidecarTrafficAccumulator).
     */
    public async userTraffic(): Promise<IMieruUserCounter[]> {
        await this.pollMetrics();
        return this.traffic.totals().map((entry) => ({
            name: entry.key,
            upBytes: entry.upBytes,
            downBytes: entry.downBytes,
        }));
    }

    private async pollMetrics(): Promise<void> {
        if (!this.isRunning()) {
            return;
        }
        const generation = this.traffic.generation;
        const output = await new Promise<string | null>((resolve) => {
            execFile(
                this.binaryPath(),
                ['get', 'metrics'],
                { encoding: 'utf8', timeout: METRICS_TIMEOUT_MS, env: this.mitaEnv() },
                (error, stdout, stderr) => {
                    resolve(error ? null : `${stdout ?? ''}\n${stderr ?? ''}`);
                },
            );
        });
        const counters = output === null ? null : parseMitaMetrics(output);
        if (!counters) {
            this.logger.debug('mieru: mita get metrics returned no metrics document');
            return;
        }
        this.traffic.observe(
            counters.map((entry) => ({
                key: entry.name,
                upBytes: entry.upBytes,
                downBytes: entry.downBytes,
            })),
            generation,
        );
    }

    /**
     * mita reloads its periodic metrics dump at start. The node keeps the
     * totals itself, so every mita process must start from zero or the
     * reloaded (possibly stale) counters would be charged twice.
     */
    private async dropMetricsDump(): Promise<void> {
        const file = process.env[ENV_MITA_METRICS_DUMP_FILE]?.trim() || MITA_METRICS_DUMP_FILE;
        await rm(file, { force: true }).catch((error: unknown) => {
            this.logger.warn(
                `mieru: could not remove ${file}: ${error instanceof Error ? error.message : String(error)}`,
            );
        });
    }

    @TrackedMutation('async', true,'mieru')
    public async reconcile(config: IMieruSidecarConfig): Promise<{ error: string | null }> {
        this.config = config;

        if (!config.enabled) {
            await this.stop();
            this.lastError = '';
            this.failStreak = 0;
            this.configFingerprint = '';
            return { error: null };
        }

        if (process.platform !== 'linux') {
            this.lastError = 'the Remnawave X mieru integration is only supported on Linux';
            return { error: this.lastError };
        }

        try {
            const built = buildMitaServerConfig(config);
            if (built.error) {
                this.lastError = built.error;
                await this.stop();
                this.configFingerprint = '';
                return { error: built.error };
            }
            const serialized = `${JSON.stringify(built.config, null, 2)}\n`;

            if (this.isRunning() && this.configFingerprint === serialized) {
                this.lastError = '';
                this.failStreak = 0;
                return { error: null };
            }

            // mita reads its config once at start; a changed config means a
            // restart. The port is probed after our own process let go of it.
            await this.stop();
            await checkMieruPortFree(config.listenPort, config.listen, config.transport);

            await mkdir(this.configDir, { recursive: true, mode: 0o700 });
            const configPath = path.join(this.configDir, 'server.json');
            await writeFile(configPath, serialized, { mode: 0o600 });

            const startError = await this.start(configPath);
            if (startError) {
                this.lastError = startError;
                this.configFingerprint = '';
                this.scheduleRestart();
                return { error: startError };
            }
            this.configFingerprint = serialized;
            this.lastError = '';
            this.failStreak = 0;
            return { error: null };
        } catch (error) {
            const message = error instanceof Error ? error.message : String(error);
            this.lastError = message;
            this.configFingerprint = '';
            this.logger.error(`mieru: ${message}`);
            await this.stop();
            this.scheduleRestart();
            return { error: message };
        }
    }

    @TrackedMutation('async', true)
    public async onApplicationShutdown(): Promise<void> {
        await this.stop();
    }

    private socketPath(): string {
        return path.join(this.configDir, 'mita.sock');
    }

    private mitaEnv(configPath?: string): NodeJS.ProcessEnv {
        const env: NodeJS.ProcessEnv = {
            PATH:
                process.env.PATH ?? '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
            HOME: process.env.HOME ?? '/root',
            MITA_UDS_PATH: this.socketPath(),
            // The node runs mita as root with no "mita" system user; the
            // socket lives in a 0700 directory instead of a mita group.
            MITA_INSECURE_UDS: '1',
            MITA_LOG_NO_TIMESTAMP: '1',
        };
        if (configPath) {
            env.MITA_CONFIG_JSON_FILE = configPath;
        }
        return env;
    }

    @TrackedMutation('async', true,'mieru')
    private async start(configPath: string): Promise<string | null> {
        const bin = this.binaryPath();
        if (!this.binaryFound()) {
            const message = `mieru: official mita binary not found at ${bin}`;
            this.logger.warn(message);
            return message;
        }

        this.stopping = false;
        await this.dropMetricsDump();
        const startLines: string[] = [];
        this.startLines = startLines;
        try {
            return await this.awaitStart(bin, configPath, startLines);
        } finally {
            this.startLines = null;
        }
    }

    private async awaitStart(
        bin: string,
        configPath: string,
        startLines: string[],
    ): Promise<string | null> {
        const child = spawn(bin, ['run'], {
            stdio: ['ignore', 'pipe', 'pipe'],
            detached: false,
            env: this.mitaEnv(configPath),
        });
        this.child = child;
        this.startedAt = Date.now();
        this.lastExit = '';

        child.stdout?.on('data', (buf: Buffer) => this.capture(buf));
        child.stderr?.on('data', (buf: Buffer) => this.capture(buf));
        child.on('error', (error) => {
            targetMutationAdmission.noteRuntimeInvalidation();
            this.lastError = `mieru: starting mita: ${error.message}`;
            this.logger.error(this.lastError);
        });
        // A start attempt owns retries until readiness is observed. Afterwards
        // an unexpected exit must schedule a fresh reconciliation itself.
        let ready = false;
        child.on('exit', (code, signal) => {
            targetMutationAdmission.noteSidecarExit('mieru',child);
            // Its in-memory counters are gone; keep what it had counted.
            this.traffic.newGeneration();
            if (this.child === child) {
                this.child = null;
                this.startedAt = null;
                this.lastExit = signal ? `signal ${signal}` : `exit ${code ?? '?'}`;
                if (!this.stopping) {
                    this.logger.warn(`mieru: mita exited (${this.lastExit})`);
                    if (ready && this.config.enabled) {
                        this.configFingerprint = '';
                        this.scheduleRestart();
                    }
                }
            }
        });

        // `mita run` keeps the daemon up even when the proxy cannot start, so
        // success is "mita status" saying RUNNING, not just a live process.
        const deadline = Date.now() + START_TIMEOUT_MS;
        while (Date.now() < deadline) {
            await sleep(START_POLL_MS);
            if (child.exitCode !== null || child.signalCode !== null || this.child !== child) {
                const hint = this.lastExit || 'exit ?';
                return `mieru: mita failed to start (${hint})${lastLineHint(startLines)}`;
            }
            const failed = startLines.find((line) => line.includes(PROXY_FAILED_MARKER));
            if (failed) {
                await this.stop();
                return `mieru: ${failed.replace(/^ERROR\s+/, '')}`;
            }
            if (this.proxyRunning()) {
                ready = true;
                this.versionCache = this.readVersion();
                this.logger.log(
                    `mieru: mita started (${bin}, ${this.versionCache ?? PINNED_VERSION}, ` +
                        `${this.config.listenPort}/${this.config.transport.toLowerCase()})`,
                );
                return null;
            }
        }
        await this.stop();
        return `mieru: mita did not report RUNNING within ${START_TIMEOUT_MS / 1000}s${lastLineHint(startLines)}`;
    }

    public combinedProxyReady():boolean{if(!targetMutationAdmission.inCombinedSidecar('mieru'))throw Error('COMBINED_SIDECAR_REFUSED');return this.proxyRunning();}

    private proxyRunning(): boolean {
        try {
            const result = spawnSync(this.binaryPath(), ['status'], {
                encoding: 'utf8',
                timeout: 2_000,
                env: this.mitaEnv(),
            });
            const text = `${result.stdout ?? ''}\n${result.stderr ?? ''}`;
            return /mita server status is "RUNNING"/.test(text);
        } catch {
            return false;
        }
    }

    private readVersion(): string | undefined {
        try {
            const result = spawnSync(this.binaryPath(), ['version'], {
                encoding: 'utf8',
                timeout: 2_000,
                env: this.mitaEnv(),
            });
            const match = `${result.stdout ?? ''}`.match(/(\d+\.\d+\.\d+\S*)/);
            return match?.[1] ?? this.versionCache;
        } catch {
            return this.versionCache;
        }
    }

    @TrackedMutation('async', true,'mieru')
    private async stop(): Promise<void> {
        this.clearRestart();
        const child = this.child;
        if (!child?.pid || child.exitCode !== null) {
            this.child = null;
            return;
        }
        // Mark intentional stop before the asynchronous final metrics read,
        // so an exit during that read cannot arm an unexpected-exit retry.
        this.stopping = true;
        await this.pollMetrics();
        if (child.exitCode !== null || child.signalCode !== null || this.child !== child) {
            this.clearRestart();
            this.stopping = false;
            return;
        }
        const pid = child.pid;
        targetMutationAdmission.expectSidecarExit('mieru',child);
        const exited = new Promise<void>((resolve) => {
            child.once('exit', () => resolve());
        });
        try {
            process.kill(pid, 'SIGTERM');
        } catch {
            if(targetMutationAdmission.inCombinedSidecar('mieru'))throw new Error('COMBINED_SIDECAR_STOP_UNCERTAIN');
            this.child = null;
            this.stopping = false;
            return;
        }
        const timedOut = await waitFor(exited, STOP_GRACE_MS);
        if (timedOut) {
            try {
                process.kill(pid, 'SIGKILL');
            } catch {
                // already gone
            }
            await waitFor(exited, STOP_FORCE_MS);
        }
        if(targetMutationAdmission.inCombinedSidecar('mieru')&&child.exitCode===null&&child.signalCode===null)throw new Error('COMBINED_SIDECAR_STOP_UNCERTAIN');
        this.child = null;
        this.startedAt = null;
        this.stopping = false;
    }

    private scheduleRestart(): void {
        this.clearRestart();
        const config = this.config;
        if (!config.enabled) {
            return;
        }
        this.failStreak += 1;
        const delay = RESTART_DELAY_MS * Math.min(this.failStreak, 6);
        this.restartTimer = setTimeout(() => {
            this.restartTimer = null;
            // Do not reapply a captured configuration after disable or a
            // different reconcile superseded it.
            if (this.config !== config || !this.config.enabled || this.stopping) return;
            void Promise.resolve()
                .then(() => {
                    if (this.config !== config || !this.config.enabled || this.stopping) return;
                    return this.reconcile(config);
                })
                .catch(() => this.logger.warn('Deferred reconciliation refused or failed'));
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
            this.startLines?.push(trimmed);
            if (this.logs.length > MAX_LOG_LINES) {
                this.logs.splice(0, this.logs.length - MAX_LOG_LINES);
            }
            this.logger.log(`mita | ${trimmed}`);
        }
    }
}

function lastLineHint(lines: string[]): string {
    return lines.length > 0 ? `: ${lines[lines.length - 1]}` : '';
}

function sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(promise: Promise<void>, ms: number): Promise<boolean> {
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
