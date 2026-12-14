/**
 * Room auto-generation for the olcRTC sidecar.
 *
 * - jitsi: any free room name on an auth-less Jitsi Meet host works, so the
 *   node picks a random name locally. The host is chosen by probing
 *   https://<host>/config.js (requested host first, then the default pool),
 *   because public instances come and go.
 * - salutejazz: runs the upstream binary in `mode: gen` (gen.amount: 1) and
 *   reads the "<code>:<password>" it prints on stdout.
 * - vkcalls: `mode: gen` cannot carry the organizer token in olcrtc v0.15.1
 *   (session.Gen passes none), so the node calls VK's calls.start with the
 *   organizer's user token itself and canonicalizes the returned join_link.
 *   The token is used for this one request only and is never stored.
 *
 * Remnawave X is AGPL-3.0-only; olcrtc (Apache-2.0) is only executed.
 */
import { spawn } from 'node:child_process';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
    buildOlcrtcGenYaml,
    canonicalVkCallsLink,
    DEFAULT_JITSI_POOL,
    generateJitsiRoomId,
    isDeadJitsiInstance,
    isGeneratableProvider,
    isOlcrtcProvider,
    isSaluteJazzRoomId,
    lastOlcrtcLogRecord,
    normalizeJitsiHost,
    OLCRTC_DEFAULT_JITSI_INSTANCE,
    OLCRTC_GENERATABLE_PROVIDERS,
    parseOlcrtcGenOutput,
    TOlcrtcProvider,
} from './olcrtc.types';

export const OLCRTC_GEN_TIMEOUT_MS = 60_000;
export const VK_CALLS_API_BASE = 'https://api.vk.me';
export const VK_CALLS_API_VERSION = '5.199';
export const JITSI_PROBE_TIMEOUT_MS = 4_000;

export interface IOlcrtcGenerateRoomRequest {
    provider: TOlcrtcProvider;
    jitsiInstance?: string;
    organizerToken?: string;
    dns?: string;
}

export interface IOlcrtcGenerateRoomResult {
    provider: TOlcrtcProvider;
    roomId: string | null;
    error: string | null;
    /** jitsi only: the host the room was created on and how it was chosen. */
    jitsiInstance?: string;
    jitsiInstanceSource?: IJitsiInstanceChoice['source'];
}

export type TFetch = (
    url: string,
    init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal },
) => Promise<{ ok: boolean; status: number; text(): Promise<string> }>;

export interface IOlcrtcRoomDeps {
    binary: string;
    fetch?: TFetch;
    vkApiBase?: string;
    timeoutMs?: number;
    /** Jitsi hosts probed when the requested one is missing or unhealthy. */
    jitsiPool?: readonly string[];
    jitsiProbeTimeoutMs?: number;
    tmpDir?: string;
}

/** Run `olcrtc <gen.yaml>` and return the room ids it printed. */
export async function runOlcrtcGen(
    binary: string,
    provider: TOlcrtcProvider,
    dns: string | undefined,
    options: { timeoutMs?: number; tmpDir?: string } = {},
): Promise<{ roomIds: string[]; error: string | null }> {
    const dir = await fs.mkdtemp(path.join(options.tmpDir ?? os.tmpdir(), 'olcrtc-gen-'));
    const configPath = path.join(dir, 'gen.yaml');
    try {
        await fs.writeFile(configPath, buildOlcrtcGenYaml(provider, dns, 1), { mode: 0o600 });
        return await new Promise((resolve) => {
            let stdout = '';
            let stderr = '';
            let settled = false;
            const child = spawn(binary, [configPath], { stdio: ['ignore', 'pipe', 'pipe'] });
            const finish = (result: { roomIds: string[]; error: string | null }) => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                resolve(result);
            };
            const timer = setTimeout(() => {
                child.kill('SIGKILL');
                finish({
                    roomIds: [],
                    error: `olcrtc gen: timed out after ${options.timeoutMs ?? OLCRTC_GEN_TIMEOUT_MS} ms`,
                });
            }, options.timeoutMs ?? OLCRTC_GEN_TIMEOUT_MS);
            timer.unref();
            child.stdout?.on('data', (buf: Buffer) => (stdout += buf.toString('utf8')));
            child.stderr?.on('data', (buf: Buffer) => (stderr += buf.toString('utf8')));
            child.on('error', (error) =>
                finish({ roomIds: [], error: `olcrtc gen: ${error.message}` }),
            );
            child.on('close', (code) => {
                const roomIds = parseOlcrtcGenOutput(stdout);
                if (code === 0 && roomIds.length > 0) {
                    finish({ roomIds, error: null });
                    return;
                }
                const lastLine = lastOlcrtcLogRecord(stderr);
                finish({
                    roomIds: [],
                    error: `olcrtc gen: ${lastLine || `exit ${code ?? '?'} without a room id`}`,
                });
            });
        });
    } finally {
        await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
    }
}

/** calls.start on behalf of the organizer; returns the canonical join link. */
export async function createVkCallsRoom(
    organizerToken: string,
    fetchImpl: TFetch,
    apiBase = VK_CALLS_API_BASE,
    timeoutMs = 20_000,
): Promise<{ roomId: string | null; error: string | null }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    timer.unref();
    try {
        const body = new URLSearchParams({
            access_token: organizerToken,
            v: VK_CALLS_API_VERSION,
        }).toString();
        const res = await fetchImpl(`${apiBase}/method/calls.start`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body,
            signal: controller.signal,
        });
        const text = await res.text();
        if (!res.ok) {
            return { roomId: null, error: `vkcalls: calls.start http ${res.status}` };
        }
        let parsed: {
            response?: { join_link?: unknown };
            error?: { error_code?: unknown; error_msg?: unknown };
        };
        try {
            parsed = JSON.parse(text);
        } catch {
            return { roomId: null, error: 'vkcalls: calls.start returned non-JSON' };
        }
        if (parsed.error) {
            return {
                roomId: null,
                error: `vkcalls: calls.start error ${String(parsed.error.error_code ?? '?')}: ${String(parsed.error.error_msg ?? '')}`.trim(),
            };
        }
        const link =
            typeof parsed.response?.join_link === 'string'
                ? canonicalVkCallsLink(parsed.response.join_link)
                : null;
        if (!link) {
            return { roomId: null, error: 'vkcalls: calls.start returned no valid join_link' };
        }
        return { roomId: link, error: null };
    } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        return { roomId: null, error: `vkcalls: calls.start failed: ${message}` };
    } finally {
        clearTimeout(timer);
    }
}

/**
 * A Jitsi Meet host is usable when https://<host>/config.js answers 200 and
 * describes an XMPP websocket and a domain. Never throws.
 */
export async function probeJitsiInstance(
    host: string,
    fetchImpl: TFetch,
    timeoutMs = JITSI_PROBE_TIMEOUT_MS,
): Promise<boolean> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    timer.unref();
    try {
        const res = await Promise.race([
            fetchImpl(`https://${host}/config.js`, {
                method: 'GET',
                headers: { Accept: 'application/javascript, text/javascript, */*' },
                signal: controller.signal,
            }),
            new Promise<never>((_, reject) =>
                controller.signal.addEventListener('abort', () =>
                    reject(new Error('jitsi probe timed out')),
                ),
            ),
        ]);
        if (res.status !== 200) {
            return false;
        }
        const body = await res.text();
        return /websocket/i.test(body) && /domain/i.test(body);
    } catch {
        return false;
    } finally {
        clearTimeout(timer);
    }
}

export interface IJitsiInstanceChoice {
    host: string;
    /** requested: the caller's host passed the probe; pool: first healthy pool host;
     *  requested-unprobed: custom host kept although nothing answered; fallback: nothing answered. */
    source: 'requested' | 'pool' | 'requested-unprobed' | 'fallback';
}

/**
 * Pick a live Jitsi host. A requested host (not a known-dead one) is probed
 * first; otherwise the pool is probed in parallel and the first healthy host
 * in pool order wins. If nothing answers, the requested host is kept, else
 * OLCRTC_DEFAULT_JITSI_INSTANCE is used, so generation never hard-fails.
 */
export async function pickJitsiInstance(
    requested: string | undefined,
    fetchImpl: TFetch,
    pool: readonly string[] = DEFAULT_JITSI_POOL,
    timeoutMs = JITSI_PROBE_TIMEOUT_MS,
): Promise<IJitsiInstanceChoice> {
    const normalized = normalizeJitsiHost(requested ?? '');
    const custom = normalized && !isDeadJitsiInstance(normalized) ? normalized : null;
    if (custom && (await probeJitsiInstance(custom, fetchImpl, timeoutMs))) {
        return { host: custom, source: 'requested' };
    }
    const candidates = [
        ...new Set(pool.map((h) => normalizeJitsiHost(h)).filter((h): h is string => !!h)),
    ].filter((h) => h !== custom && !isDeadJitsiInstance(h));
    const results = await Promise.all(
        candidates.map((h) => probeJitsiInstance(h, fetchImpl, timeoutMs)),
    );
    const healthy = candidates.find((_, i) => results[i]);
    if (healthy) {
        return { host: healthy, source: 'pool' };
    }
    if (custom) {
        return { host: custom, source: 'requested-unprobed' };
    }
    return { host: OLCRTC_DEFAULT_JITSI_INSTANCE, source: 'fallback' };
}

export async function generateOlcrtcRoom(
    request: IOlcrtcGenerateRoomRequest,
    deps: IOlcrtcRoomDeps,
): Promise<IOlcrtcGenerateRoomResult> {
    const provider = request.provider;
    if (!isOlcrtcProvider(provider)) {
        return {
            provider,
            roomId: null,
            error: `olcrtc: unknown provider "${String(provider)}"`,
        };
    }
    if (!isGeneratableProvider(provider)) {
        return {
            provider,
            roomId: null,
            error: `olcrtc: provider "${provider}" cannot auto-generate rooms (supported: ${OLCRTC_GENERATABLE_PROVIDERS.join(', ')}); create the room in the service and pass roomId`,
        };
    }

    if (provider === 'jitsi') {
        const fetchImpl = deps.fetch ?? (globalThis.fetch as unknown as TFetch);
        const choice = await pickJitsiInstance(
            request.jitsiInstance,
            fetchImpl,
            deps.jitsiPool ?? DEFAULT_JITSI_POOL,
            deps.jitsiProbeTimeoutMs ?? JITSI_PROBE_TIMEOUT_MS,
        );
        return {
            provider,
            roomId: generateJitsiRoomId(choice.host),
            error: null,
            jitsiInstance: choice.host,
            jitsiInstanceSource: choice.source,
        };
    }

    if (provider === 'vkcalls') {
        const token = request.organizerToken?.trim();
        if (!token) {
            return {
                provider,
                roomId: null,
                error: 'olcrtc: vkcalls room generation needs organizerToken (a VK user access token of the call organizer)',
            };
        }
        const fetchImpl = deps.fetch ?? (globalThis.fetch as unknown as TFetch);
        const { roomId, error } = await createVkCallsRoom(token, fetchImpl, deps.vkApiBase);
        return { provider, roomId, error };
    }

    // salutejazz: upstream mode: gen.
    const { roomIds, error } = await runOlcrtcGen(deps.binary, provider, request.dns, {
        timeoutMs: deps.timeoutMs,
        tmpDir: deps.tmpDir,
    });
    if (error) {
        return { provider, roomId: null, error };
    }
    const roomId = roomIds[0];
    if (!isSaluteJazzRoomId(roomId)) {
        return { provider, roomId: null, error: 'olcrtc gen: unexpected salutejazz room id shape' };
    }
    return { provider, roomId, error: null };
}
