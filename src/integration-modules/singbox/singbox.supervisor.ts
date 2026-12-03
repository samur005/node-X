import { ChildProcess, spawn, spawnSync } from 'node:child_process';
import { accessSync, constants as fsConstants } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';

import { Injectable, Logger, OnApplicationShutdown } from '@nestjs/common';

import {
    DEFAULT_SINGBOX_CONFIG_DIR,
    materializeAnytlsTls,
    materializeNaiveTls,
} from './singbox.certs';
import { buildSingboxConfig } from './singbox.config';
import { checkTcpPortFree, checkUdpPortFree } from './singbox.port';
import {
    hasActiveInbounds,
    type ISingboxSidecarConfig,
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

    public async reconcile(config: ISingboxSidecarConfig): Promise<{ error: string | null }> {
        this.enabled = config.enabled;
        this.lastConfig = config;
        this.configDir = process.env[ENV_SINGBOX_CONFIG_DIR]?.trim() || DEFAULT_SINGBOX_CONFIG_DIR;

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
                this.lastError = '';
                this.failStreak = 0;
                return { error: null };
            }

            const startError = await this.start(prepared.configPath);
            if (startError) {
                this.lastError = startError;
                this.scheduleRestart();
                return { error: startError };
            }
            this.configFingerprint = prepared.fingerprint;
            this.lastError = '';
            this.failStreak = 0;
            return { error: null };
        } catch (error) {
            const message = error instanceof Error ? error.message : String(error);
            this.lastError = message;
            this.logger.error(this.lastError);
            await this.stop();
            this.scheduleRestart();
            return { error: message };
        }
    }

    public async onApplicationShutdown(): Promise<void> {
        await this.stop();
    }

    private async prepare(
        config: ISingboxSidecarConfig,
        probePorts: boolean,
    ): Promise<{
        error: string | null;
        configPath: string;
        fingerprint: string;
        inbounds: ISingboxStatus['inbounds'];
    }> {
        const inbounds: ISingboxStatus['inbounds'] = {};
        await mkdir(this.configDir, { recursive: true, mode: 0o700 });

        let tlsPaths: { certificatePath: string; keyPath: string } | undefined;
        let naiveTlsPaths: { certificatePath: string; keyPath: string } | undefined;
        if (config.anytls) {
            const portError = validateListenPort(config.anytls.listenPort);
            if (portError) {
                inbounds.anytls = {
                    listenPort: config.anytls.listenPort,
                    users: config.anytls.users.length,
                    tls: false,
                    error: portError,
                };
                return { error: portError, configPath: '', fingerprint: '', inbounds };
            }
            if (probePorts) {
                await checkTcpPortFree(config.anytls.listenPort, config.anytls.listen);
            }
            tlsPaths = await materializeAnytlsTls(config.anytls, this.configDir);
            inbounds.anytls = {
                listenPort: config.anytls.listenPort,
                users: config.anytls.users.length,
                tls: true,
            };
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
                return { error: message, configPath: '', fingerprint: '', inbounds };
            };
            const portError = validateNaiveListenPort(naive.listenPort);
            if (portError) {
                return fail(portError);
            }
            if (
                config.anytls &&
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
                naiveTlsPaths = await materializeNaiveTls(naive, this.configDir);
            } catch (error) {
                return fail(error instanceof Error ? error.message : String(error));
            }
            inbounds.naive = { ...status, tls: true };
        }

        const built = buildSingboxConfig(config, tlsPaths, naiveTlsPaths);
        if (built.error) {
            if (inbounds.anytls) {
                inbounds.anytls.error = built.error;
            }
            if (inbounds.naive) {
                inbounds.naive.error = built.error;
            }
            return { error: built.error, configPath: '', fingerprint: '', inbounds };
        }

        const configPath = path.join(this.configDir, 'config.json');
        const serialized = `${JSON.stringify(built.config, null, 2)}\n`;
        await writeFile(configPath, serialized, { mode: 0o600 });
        return {
            error: null,
            configPath,
            fingerprint: serialized,
            inbounds,
        };
    }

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

        child.stdout?.on('data', (buf: Buffer) => this.capture(buf));
        child.stderr?.on('data', (buf: Buffer) => this.capture(buf));
        child.on('error', (error) => {
            this.lastError = `sing-box: starting sidecar: ${error.message}`;
            this.logger.error(this.lastError);
        });

        const earlyExit = this.waitForExit(child, START_PROBE_MS);
        child.on('exit', (code, signal) => {
            if (this.child === child) {
                this.child = null;
                this.startedAt = null;
                this.lastExit = signal ? `signal ${signal}` : `exit ${code ?? '?'}`;
                if (!this.stopping) {
                    this.logger.warn(`sing-box: sidecar exited (${this.lastExit})`);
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

    private async stop(): Promise<void> {
        this.clearRestart();
        const child = this.child;
        if (!child?.pid || child.exitCode !== null) {
            this.child = null;
            return;
        }
        this.stopping = true;
        const pid = child.pid;
        const exited = new Promise<void>((resolve) => {
            const done = () => resolve();
            child.once('exit', done);
        });
        try {
            process.kill(pid, 'SIGTERM');
        } catch {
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
        this.child = null;
        this.startedAt = null;
        this.stopping = false;
    }

    private scheduleRestart(): void {
        this.clearRestart();
        const config = this.lastConfig;
        if (!config) {
            return;
        }
        this.failStreak += 1;
        const delay = RESTART_DELAY_MS * Math.min(this.failStreak, 6);
        this.restartTimer = setTimeout(() => {
            void this.reconcile(config);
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
