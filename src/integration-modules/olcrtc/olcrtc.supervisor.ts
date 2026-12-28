import { TrackedMutation, targetMutationAdmission } from '@common/management/target-mutation-admission';

import type {
    IOlcrtcKeyEntry,
    IOlcrtcKeyTraffic,
    IOlcrtcSidecarConfig,
    IOlcrtcSidecarStatus,
    IOlcrtcStats,
    TOlcrtcProvider,
    TOlcrtcTransport,
} from './olcrtc.types';

import { ChildProcess, execFile, spawn } from 'node:child_process';
import { accessSync, constants as fsConstants, promises as fs } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import process from 'node:process';

import { Injectable, Logger, OnApplicationShutdown } from '@nestjs/common';

import { generateOlcrtcRoom } from './olcrtc.rooms';
import type { IOlcrtcGenerateRoomRequest, IOlcrtcGenerateRoomResult } from './olcrtc.rooms';
import {
    buildOlcrtcKeysFile,
    buildOlcrtcServerYaml,
    isDeadJitsiInstance,
    isGeneratableProvider,
    jitsiRoomHost,
    OLCRTC_DEFAULT_STATS_PORT,
    olcrtcTrafficFromStats,
    parseOlcrtcStats,
    resolveOlcrtcTransport,
    sanitizeOlcrtcSyncRequest,
    stripOlcrtcLogPrefix,
    validateOlcrtcRoomId,
} from './olcrtc.types';

export const DEFAULT_OLCRTC_BIN = '/usr/local/bin/olcrtc';
export const DEFAULT_OLCRTC_CONFIG_DIR = '/var/lib/remnawave/olcrtc';
export const ENV_OLCRTC_BIN = 'OLCRTC_BIN';

const MAX_LOG_LINES = 500;
const STOP_GRACE_MS = 5_000;
const STOP_FORCE_MS = 2_000;
const RESTART_DELAY_MS = 5_000;
const STATS_TIMEOUT_MS = 1_500;

interface IGeneratedRoomCache {
    provider: TOlcrtcProvider;
    roomId: string;
    jitsiInstance?: string;
    createdAt: number;
}

export interface IOlcrtcSyncResult {
    error: string | null;
    running: boolean;
    provider: TOlcrtcProvider | null;
    transport: TOlcrtcTransport | null;
    roomId: string | null;
    roomGenerated: boolean;
    keys: number;
}

@Injectable()
export class OlcrtcSupervisorService implements OnApplicationShutdown {
    private readonly logger = new Logger(OlcrtcSupervisorService.name);

    private child: ChildProcess | null = null;
    private startedAt: number | null = null;
    private lastError = '';
    private lastExit = '';
    private enabled = false;
    private configDir = DEFAULT_OLCRTC_CONFIG_DIR;
    private restartTimer: NodeJS.Timeout | null = null;
    private failStreak = 0;
    private stopping = false;
    private latestConfig: IOlcrtcSidecarConfig | null = null;
    private yamlFingerprint = '';
    private keysFingerprint = '';
    private statsPort = OLCRTC_DEFAULT_STATS_PORT;
    private keys: IOlcrtcKeyEntry[] = [];
    private provider: TOlcrtcProvider | null = null;
    private transport: TOlcrtcTransport | null = null;
    private roomId: string | null = null;
    private roomGenerated = false;
    private version: string | undefined;
    private readonly logs: string[] = [];
    private queue: Promise<unknown> = Promise.resolve();

    public binaryPath(): string {
        const fromEnv = process.env[ENV_OLCRTC_BIN]?.trim();
        return fromEnv && fromEnv.length > 0 ? fromEnv : DEFAULT_OLCRTC_BIN;
    }

    public binaryFound(): boolean {
        try {
            accessSync(this.binaryPath(), fsConstants.X_OK);
            return true;
        } catch {
            return false;
        }
    }

    public resolveConfigDir(configDir?: string): string {
        const raw = configDir?.trim();
        if (!raw) {
            return DEFAULT_OLCRTC_CONFIG_DIR;
        }
        return path.isAbsolute(raw) ? raw : path.resolve(raw);
    }

    public isRunning(): boolean {
        return Boolean(this.child?.pid) && this.child?.exitCode === null;
    }

    public async status(): Promise<IOlcrtcSidecarStatus> {
        const running = this.isRunning();
        const stats = running ? await this.fetchStats() : null;
        return {
            supported: process.platform === 'linux',
            enabled: this.enabled,
            running,
            pid: running && this.child?.pid ? this.child.pid : 0,
            uptime:
                running && this.startedAt ? Math.floor((Date.now() - this.startedAt) / 1000) : 0,
            binary: this.binaryPath(),
            binaryFound: this.binaryFound(),
            version: await this.readVersion(),
            provider: this.provider ?? undefined,
            roomId: this.roomId ?? undefined,
            roomGenerated: this.roomGenerated,
            transport: this.transport ?? undefined,
            link: stats?.link ?? 'unknown',
            keys: this.keys.length,
            egress: 'direct',
            error: this.lastError || undefined,
            lastExit: !running && this.lastExit ? this.lastExit : undefined,
            logs: this.logs.slice(-100),
        };
    }

    /** Per-key counters from olcrtc's loopback GET /stats (empty when not running). */
    public async traffic(): Promise<IOlcrtcKeyTraffic[]> {
        if (!this.isRunning()) {
            return [];
        }
        const stats = await this.fetchStats();
        if (!stats) {
            return [];
        }
        return olcrtcTrafficFromStats(stats, this.keys);
    }

    @TrackedMutation('async', true)
    public async generateRoom(
        request: IOlcrtcGenerateRoomRequest,
    ): Promise<IOlcrtcGenerateRoomResult> {
        await fs.mkdir(this.configDir, { recursive: true, mode: 0o700 }).catch(() => undefined);
        const result = await generateOlcrtcRoom(request, {
            binary: this.binaryPath(),
            tmpDir: this.configDir,
        });
        if (result.error) {
            this.logger.warn(`olcrtc: room generation failed: ${result.error}`);
        } else {
            this.logger.log(
                `olcrtc: generated a ${result.provider} room${
                    result.jitsiInstance
                        ? ` on ${result.jitsiInstance} (${result.jitsiInstanceSource})`
                        : ''
                }`,
            );
        }
        return result;
    }

    /** Serialized: a slow room generation must not interleave with another sync. */
    @TrackedMutation('async', true,'olcrtc')
    public reconcile(config: IOlcrtcSidecarConfig): Promise<IOlcrtcSyncResult> {
        this.clearRestart();
        const run = this.queue.then(() => this.reconcileNow(config));
        this.queue = run.catch(() => undefined);
        return run;
    }

    @TrackedMutation('async', true)
    public async onApplicationShutdown(): Promise<void> {
        this.enabled=false;this.latestConfig=null;
        await this.stop();
    }

    private result(error: string | null): IOlcrtcSyncResult {
        return {
            error,
            running: this.isRunning(),
            provider: this.provider,
            transport: this.transport,
            roomId: this.roomId,
            roomGenerated: this.roomGenerated,
            keys: this.keys.length,
        };
    }

    private fail(message: string): IOlcrtcSyncResult {
        this.lastError = message;
        this.logger.error(message);
        return this.result(message);
    }

    private async reconcileNow(config: IOlcrtcSidecarConfig): Promise<IOlcrtcSyncResult> {
        const sanitized = sanitizeOlcrtcSyncRequest(config);
        if(targetMutationAdmission.inCombinedSidecar('olcrtc')){if(sanitized.enabled&&(!sanitized.instance?.roomId||sanitized.instance.autoGenerateRoom))throw new Error('FLEET_FIXED_ROOM_REQUIRED');if(this.isRunning())await this.stop();}
        this.enabled = sanitized.enabled;
        this.configDir = this.resolveConfigDir(sanitized.configDir);
        this.latestConfig = sanitized;
        this.keys = sanitized.keys;

        if (!sanitized.enabled || !sanitized.instance) {
            await this.stop();
            this.lastError = '';
            this.failStreak = 0;
            this.yamlFingerprint = '';
            this.keysFingerprint = '';
            if (sanitized.enabled && !sanitized.instance) {
                return this.fail('olcrtc: enabled without an instance');
            }
            return this.result(null);
        }

        if (process.platform !== 'linux') {
            return this.fail('olcRTC is only supported on Linux');
        }

        const instance = sanitized.instance;
        const { transport, error: transportError } = resolveOlcrtcTransport(instance);
        if (!transport) {
            return this.fail(transportError ?? 'olcrtc: invalid transport');
        }
        this.provider = instance.provider;
        this.transport = transport;

        try {
            await fs.mkdir(this.configDir, { recursive: true, mode: 0o700 });
        } catch (error) {
            return this.fail(`olcrtc: creating ${this.configDir}: ${errorMessage(error)}`);
        }

        let roomId = instance.roomId ?? '';
        let generated = false;
        if (!roomId) {
            if (!instance.autoGenerateRoom) {
                return this.fail('olcrtc: roomId is empty and autoGenerateRoom is off');
            }
            if (!isGeneratableProvider(instance.provider)) {
                return this.fail(
                    `olcrtc: provider "${instance.provider}" cannot auto-generate rooms; set roomId`,
                );
            }
            const cached = await this.readRoomCache();
            if (
                cached &&
                cached.provider === instance.provider &&
                (instance.provider !== 'jitsi' ||
                    ((!instance.jitsiInstance || cached.jitsiInstance === instance.jitsiInstance) &&
                        !isDeadJitsiInstance(jitsiRoomHost(cached.roomId))))
            ) {
                roomId = cached.roomId;
            } else {
                const created = await this.generateRoom({
                    provider: instance.provider,
                    jitsiInstance: instance.jitsiInstance,
                    organizerToken: instance.organizerToken,
                    dns: instance.dns,
                });
                if (!created.roomId) {
                    return this.fail(created.error ?? 'olcrtc: room generation failed');
                }
                roomId = created.roomId;
                await this.writeRoomCache({
                    provider: instance.provider,
                    roomId,
                    jitsiInstance: instance.jitsiInstance,
                    createdAt: Date.now(),
                });
            }
            generated = true;
        }

        const roomError = validateOlcrtcRoomId(instance.provider, roomId);
        if (roomError) {
            return this.fail(roomError);
        }
        this.roomId = roomId;
        this.roomGenerated = generated;

        if (sanitized.keys.length === 0) {
            // olcrtc refuses an empty keys_file (and a SIGHUP reload of one ends the run).
            await this.stop();
            this.yamlFingerprint = '';
            this.keysFingerprint = '';
            this.lastError = '';
            this.logger.log('olcrtc: no enabled keys; sidecar stays stopped');
            return this.result(null);
        }

        this.statsPort = instance.statsPort ?? OLCRTC_DEFAULT_STATS_PORT;
        const keysBody = buildOlcrtcKeysFile(sanitized.keys);
        const yaml = buildOlcrtcServerYaml({
            instance,
            transport,
            roomId,
            keysFile: this.keysPath(),
            statsListen: `127.0.0.1:${this.statsPort}`,
        });

        try {
            await this.writeAtomic(this.keysPath(), keysBody);
            await this.writeAtomic(this.configPath(), yaml);
        } catch (error) {
            return this.fail(`olcrtc: writing config: ${errorMessage(error)}`);
        }

        const yamlChanged = yaml !== this.yamlFingerprint;
        const keysChanged = keysBody !== this.keysFingerprint;
        this.yamlFingerprint = yaml;
        this.keysFingerprint = keysBody;

        if (this.isRunning() && !yamlChanged) {
            if (keysChanged) {
                this.sighup();
            }
            this.lastError = '';
            this.failStreak = 0;
            return this.result(null);
        }

        if (this.isRunning()) {
            await this.stop();
        }

        const startError = this.start();
        if (startError) {
            return this.fail(startError);
        }
        this.lastError = '';
        return this.result(null);
    }

    private configPath(): string {
        return path.join(this.configDir, 'server.yaml');
    }

    private keysPath(): string {
        return path.join(this.configDir, 'keys.txt');
    }

    private roomCachePath(): string {
        return path.join(this.configDir, 'room.json');
    }

    private async writeAtomic(file: string, body: string): Promise<void> {
        const tmp = `${file}.tmp`;
        await fs.writeFile(tmp, body, { mode: 0o600 });
        await fs.rename(tmp, file);
    }

    private async readRoomCache(): Promise<IGeneratedRoomCache | null> {
        try {
            const parsed = JSON.parse(
                await fs.readFile(this.roomCachePath(), 'utf8'),
            ) as IGeneratedRoomCache | null;
            return parsed && typeof parsed.roomId === 'string' && parsed.roomId ? parsed : null;
        } catch {
            return null;
        }
    }

    private async writeRoomCache(cache: IGeneratedRoomCache): Promise<void> {
        try {
            await this.writeAtomic(this.roomCachePath(), `${JSON.stringify(cache, null, 2)}\n`);
        } catch (error) {
            this.logger.warn(`olcrtc: could not cache generated room: ${errorMessage(error)}`);
        }
    }

    private fetchStats(): Promise<IOlcrtcStats | null> {
        return new Promise((resolve) => {
            const req = http.get(
                {
                    host: '127.0.0.1',
                    port: this.statsPort,
                    path: '/stats',
                    timeout: STATS_TIMEOUT_MS,
                },
                (res) => {
                    let body = '';
                    res.setEncoding('utf8');
                    res.on('data', (chunk: string) => {
                        body += chunk;
                        if (body.length > 4 * 1024 * 1024) req.destroy();
                    });
                    res.on('end', () => {
                        try {
                            resolve(parseOlcrtcStats(JSON.parse(body)));
                        } catch {
                            resolve(null);
                        }
                    });
                },
            );
            req.on('timeout', () => req.destroy());
            req.on('error', () => resolve(null));
        });
    }

    private async readVersion(): Promise<string | undefined> {
        if (this.version !== undefined || !this.binaryFound()) {
            return this.version || undefined;
        }
        this.version = await new Promise<string>((resolve) => {
            execFile(this.binaryPath(), ['-version'], { timeout: 5_000 }, (error, stdout) => {
                const match = /olcrtc\s+(\S+)/.exec(String(stdout ?? ''));
                resolve(error || !match ? '' : match[1]);
            });
        });
        return this.version || undefined;
    }

    @TrackedMutation('sync', true,'olcrtc')
    private start(): string | null {
        const bin = this.binaryPath();
        if (!this.binaryFound()) {
            const message = `olcrtc: binary not found at ${bin}`;
            this.logger.warn(message);
            return message;
        }

        this.stopping = false;
        const child = spawn(bin, [this.configPath()], {
            stdio: ['ignore', 'pipe', 'pipe'],
            detached: false,
            cwd: this.configDir,
        });
        this.child = child;
        this.startedAt = Date.now();
        this.lastExit = '';

        child.stdout?.on('data', (buf: Buffer) => this.capture(buf));
        child.stderr?.on('data', (buf: Buffer) => this.capture(buf));
        child.on('error', (error) => {
            targetMutationAdmission.noteRuntimeInvalidation();
            this.lastError = `olcrtc: starting sidecar: ${error.message}`;
            this.logger.error(this.lastError);
        });
        child.on('exit', (code, signal) => {
            targetMutationAdmission.noteSidecarExit('olcrtc',child);
            if (this.child !== child) {
                return;
            }
            this.child = null;
            this.startedAt = null;
            this.lastExit = signal ? `signal ${signal}` : `exit ${code ?? '?'}`;
            if (!this.stopping) {
                this.logger.warn(`olcrtc: sidecar exited (${this.lastExit})`);
                if (this.enabled && this.latestConfig) {
                    this.yamlFingerprint = '';
                    this.scheduleRestart(this.latestConfig);
                }
            }
        });

        this.logger.log(
            `olcrtc: sidecar started (${bin}, ${this.provider}/${this.transport}, ${this.keys.length} key(s))`,
        );
        return null;
    }

    @TrackedMutation('sync', true,'olcrtc')
    private sighup(): void {
        if (!this.child?.pid) {
            return;
        }
        try {
            process.kill(this.child.pid, 'SIGHUP');
            this.logger.log('olcrtc: sent SIGHUP to reload crypto.keys_file');
        } catch (error) {
            this.logger.warn(`olcrtc: SIGHUP failed: ${errorMessage(error)}`);
        }
    }

    @TrackedMutation('async', true,'olcrtc')
    private async stop(): Promise<void> {
        this.clearRestart();
        const child = this.child;
        if (!child?.pid || child.exitCode !== null) {
            this.child = null;
            return;
        }
        this.stopping = true;
        const pid = child.pid;
        targetMutationAdmission.expectSidecarExit('olcrtc',child);
        const exited = new Promise<void>((resolve) => {
            child.once('exit', () => resolve());
        });
        try {
            process.kill(pid, 'SIGTERM');
        } catch {
            if(targetMutationAdmission.inCombinedSidecar('olcrtc'))throw new Error('FLEET_SIDECAR_STOP_UNCERTAIN');
            this.child = null;
            this.stopping = false;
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
        if(targetMutationAdmission.inCombinedSidecar('olcrtc')&&child.exitCode===null&&child.signalCode===null)throw new Error('FLEET_SIDECAR_STOP_UNCERTAIN');
        this.child = null;
        this.startedAt = null;
        this.stopping = false;
    }

    private scheduleRestart(config: IOlcrtcSidecarConfig): void {
        this.clearRestart();
        if(!this.enabled||this.latestConfig!==config)return;
        this.failStreak += 1;
        const delay = RESTART_DELAY_MS * Math.min(this.failStreak, 6);
        this.restartTimer = setTimeout(() => {
            this.restartTimer=null;if(!this.enabled||this.latestConfig!==config||this.stopping)return;
            void Promise.resolve().then(() => {if(this.enabled&&this.latestConfig===config&&!this.stopping)return this.reconcile(config);}).catch(() => this.logger.warn('Deferred reconciliation refused or failed'));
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
            const trimmed = stripOlcrtcLogPrefix(line);
            if (!trimmed) {
                continue;
            }
            this.logs.push(trimmed);
            if (this.logs.length > MAX_LOG_LINES) {
                this.logs.splice(0, this.logs.length - MAX_LOG_LINES);
            }
            this.logger.log(`olcrtc | ${trimmed}`);
        }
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

function errorMessage(error: unknown): string {
    return error instanceof Error ? error.message : String(error);
}
