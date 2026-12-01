/**
 * olcRTC sidecar types and pure helpers (YAML/keys rendering, /stats and
 * `mode: gen` parsing, room-id generation and validation).
 *
 * Remnawave X is AGPL-3.0-only. The olcrtc engine itself is
 * ghostlane-project/olcrtc (Apache-2.0) and runs as an unmodified upstream
 * binary; this file only talks to its documented YAML, keys-file, stdout and
 * loopback GET /stats surfaces.
 */
import { createHash, randomBytes } from 'node:crypto';

export const OLCRTC_PROVIDERS = [
    'jitsi',
    'telemost',
    'wbstream',
    'salutejazz',
    'vkcalls',
    'mtslink',
    'max',
] as const;
export type TOlcrtcProvider = (typeof OLCRTC_PROVIDERS)[number];

export const OLCRTC_TRANSPORTS = [
    'datachannel',
    'vp8channel',
    'seichannel',
    'videochannel',
] as const;
export type TOlcrtcTransport = (typeof OLCRTC_TRANSPORTS)[number];

/**
 * Provider × transport pairs that pass upstream's E2E matrix
 * (docs/settings.md, docs/providers.md of olcrtc v0.15.1). The first entry is
 * the default transport for the provider. wbstream + datachannel additionally
 * needs an account token with publish rights (auth.token).
 */
export const OLCRTC_PROVIDER_TRANSPORTS: Record<TOlcrtcProvider, readonly TOlcrtcTransport[]> = {
    jitsi: ['datachannel', 'vp8channel', 'seichannel', 'videochannel'],
    telemost: ['vp8channel', 'videochannel'],
    wbstream: ['vp8channel', 'seichannel', 'videochannel', 'datachannel'],
    salutejazz: ['datachannel'],
    vkcalls: ['vp8channel'],
    mtslink: ['vp8channel'],
    max: ['datachannel'],
};

/** Providers whose rooms the node can create on its own. */
export const OLCRTC_GENERATABLE_PROVIDERS = ['jitsi', 'salutejazz', 'vkcalls'] as const;
export type TOlcrtcGeneratableProvider = (typeof OLCRTC_GENERATABLE_PROVIDERS)[number];

/**
 * Public Jitsi Meet hosts from upstream docs/jitsi.instances.yaml, in probe
 * priority order. The first four were verified live (config.js +
 * wss://<host>/xmpp-websocket); the rest are lower-priority fallbacks. They
 * come and go, so room generation probes them instead of trusting the list.
 */
export const OLCRTC_DEFAULT_JITSI_POOL = [
    'meet.mamba.group',
    'meet.mirox.chat',
    'conf.expressmoney.com',
    'meet.riddlerx.org',
    'conference.ct.placetime.team',
    'jitsy.amateusfox.online',
    'meet.ecopsy.com',
    'webinar.knomary.dev',
    'meet.playform.ru',
    'webinar.devknomarylms.ru',
    'zgn-y-vc01.zignotch.com',
    'm.catonmoon.com',
    'conf.hyperia.space',
    'jitsi.etudevs.ru',
] as const;
export const DEFAULT_JITSI_POOL: readonly string[] = OLCRTC_DEFAULT_JITSI_POOL;
/** Kept for compatibility: the probe pool. */
export const OLCRTC_JITSI_INSTANCES = OLCRTC_DEFAULT_JITSI_POOL;

/** Used when every probe fails (e.g. a restricted network), so generation never hard-fails. */
export const OLCRTC_DEFAULT_JITSI_INSTANCE = 'meet.mamba.group';
export const DEFAULT_JITSI_INSTANCE = OLCRTC_DEFAULT_JITSI_INSTANCE;

/** Known-dead hosts: treated as "no instance requested" and never reused from cache. */
export const OLCRTC_DEAD_JITSI_INSTANCES: readonly string[] = ['meet.egovm.ru'];

export function isDeadJitsiInstance(host: string | null | undefined): boolean {
    return !!host && OLCRTC_DEAD_JITSI_INSTANCES.includes(host.toLowerCase());
}

/** Host part of a jitsi room id (https://<host>/<room>), or null. */
export function jitsiRoomHost(roomId: string): string | null {
    const m = /^(?:https:\/\/)?([^/]+)\//.exec(roomId);
    return m ? m[1].toLowerCase() : null;
}

export const OLCRTC_DEFAULT_DNS = '8.8.8.8:53';
export const OLCRTC_DEFAULT_STATS_PORT = 18970;
export const OLCRTC_KEY_ID_LEN = 16;

export interface IOlcrtcSocksProxy {
    addr: string;
    port: number;
    user?: string;
    pass?: string;
}

export interface IOlcrtcVp8 {
    fps?: number;
    batchSize?: number;
}

export interface IOlcrtcSei {
    fps?: number;
    batchSize?: number;
    fragmentSize?: number;
    ackTimeoutMs?: number;
}

export interface IOlcrtcVideo {
    width?: number;
    height?: number;
    fps?: number;
    codec?: 'qrcode' | 'tile';
    qrSize?: number;
    qrRecovery?: 'low' | 'medium' | 'high' | 'highest';
    tileModule?: number;
    tileRs?: number;
}

export interface IOlcrtcInstance {
    provider: TOlcrtcProvider;
    transport?: TOlcrtcTransport;
    /** Room id / URL as olcrtc's room.id takes it. Empty + autoGenerateRoom → the node makes one. */
    roomId?: string;
    autoGenerateRoom?: boolean;
    /** Jitsi host (or https://host) used when the node generates a jitsi room. */
    jitsiInstance?: string;
    /** VK user access token of the call organizer, used only to create a vkcalls room. Never written to disk. */
    organizerToken?: string;
    /** auth.token (wbstream account token / max calls token). */
    authToken?: string;
    dns?: string;
    /** lifecycle.max_session_duration, e.g. "6h". */
    maxSessionDuration?: string;
    /** dtls.profile, e.g. "chrome-linux-138-compat-v1"; empty/"off" = stock pion. */
    dtlsProfile?: string;
    /** Loopback port for GET /stats (127.0.0.1:<port>). */
    statsPort?: number;
    socksProxy?: IOlcrtcSocksProxy | null;
    vp8?: IOlcrtcVp8;
    sei?: IOlcrtcSei;
    video?: IOlcrtcVideo;
    debug?: boolean;
}

export interface IOlcrtcKeyEntry {
    /** Panel-side identifier (user uuid / short uuid); echoed back by /traffic. */
    id: string;
    /** 64-char hex (32 bytes) per-user key — goes into crypto.keys_file. */
    key: string;
    enabled?: boolean;
}

export interface IOlcrtcSidecarConfig {
    enabled: boolean;
    instance: IOlcrtcInstance | null;
    keys: IOlcrtcKeyEntry[];
    configDir?: string;
}

export interface IOlcrtcKeyTraffic {
    id: string;
    keyId: string;
    rxBytes: number;
    txBytes: number;
}

export type TOlcrtcLinkState = 'connecting' | 'up' | 'down' | 'unknown';

export interface IOlcrtcStats {
    link: TOlcrtcLinkState;
    keys: Record<string, { up: number; down: number }>;
    total: { up: number; down: number };
}

export interface IOlcrtcSidecarStatus {
    supported: boolean;
    enabled: boolean;
    running: boolean;
    pid: number;
    uptime: number;
    binary: string;
    binaryFound: boolean;
    version?: string;
    provider?: TOlcrtcProvider;
    roomId?: string;
    roomGenerated: boolean;
    transport?: TOlcrtcTransport;
    link: TOlcrtcLinkState;
    keys: number;
    egress: 'direct';
    error?: string;
    lastExit?: string;
    logs: string[];
}

const HEX64 = /^[0-9a-f]{64}$/;

export function isOlcrtcProvider(value: unknown): value is TOlcrtcProvider {
    return typeof value === 'string' && (OLCRTC_PROVIDERS as readonly string[]).includes(value);
}

export function isOlcrtcTransport(value: unknown): value is TOlcrtcTransport {
    return typeof value === 'string' && (OLCRTC_TRANSPORTS as readonly string[]).includes(value);
}

export function isGeneratableProvider(value: unknown): value is TOlcrtcGeneratableProvider {
    return (
        typeof value === 'string' &&
        (OLCRTC_GENERATABLE_PROVIDERS as readonly string[]).includes(value)
    );
}

export function normalizeOlcrtcKey(key: unknown): string | null {
    if (typeof key !== 'string') return null;
    const k = key.trim().toLowerCase();
    return HEX64.test(k) ? k : null;
}

/** olcrtc's key id: hex(sha256(rawKeyBytes))[:16] (internal/crypto/ring.go). */
export function olcrtcKeyId(keyHex: string): string {
    return createHash('sha256')
        .update(Buffer.from(keyHex, 'hex'))
        .digest('hex')
        .slice(0, OLCRTC_KEY_ID_LEN);
}

/** A fresh 32-byte key in the hex form olcrtc expects (same as `openssl rand -hex 32`). */
export function generateOlcrtcKey(): string {
    return randomBytes(32).toString('hex');
}

const posInt = (value: unknown): number | undefined =>
    typeof value === 'number' && Number.isInteger(value) && value > 0 ? value : undefined;
const str = (value: unknown): string | undefined =>
    typeof value === 'string' && value.trim() !== '' ? value.trim() : undefined;

function pick<T extends object>(obj: T): T {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
        if (v !== undefined) out[k] = v;
    }
    return out as T;
}

/** Keep only known fields; drop malformed / disabled / duplicate keys. */
export function sanitizeOlcrtcSyncRequest(input: IOlcrtcSidecarConfig): IOlcrtcSidecarConfig {
    const raw = input.instance as (IOlcrtcInstance & Record<string, unknown>) | null | undefined;
    let instance: IOlcrtcInstance | null = null;
    if (raw && typeof raw === 'object') {
        const proxy = raw.socksProxy;
        instance = pick<IOlcrtcInstance>({
            provider: raw.provider,
            transport: isOlcrtcTransport(raw.transport) ? raw.transport : undefined,
            roomId: str(raw.roomId),
            autoGenerateRoom: raw.autoGenerateRoom === true ? true : undefined,
            jitsiInstance: str(raw.jitsiInstance),
            organizerToken: str(raw.organizerToken),
            authToken: str(raw.authToken),
            dns: str(raw.dns),
            maxSessionDuration: str(raw.maxSessionDuration),
            dtlsProfile: str(raw.dtlsProfile),
            statsPort: posInt(raw.statsPort),
            socksProxy:
                proxy && typeof proxy === 'object' && str(proxy.addr) && posInt(proxy.port)
                    ? pick<IOlcrtcSocksProxy>({
                          addr: str(proxy.addr) as string,
                          port: posInt(proxy.port) as number,
                          user: str(proxy.user),
                          pass: typeof proxy.pass === 'string' ? proxy.pass : undefined,
                      })
                    : undefined,
            vp8: raw.vp8
                ? pick<IOlcrtcVp8>({
                      fps: posInt(raw.vp8.fps),
                      batchSize: posInt(raw.vp8.batchSize),
                  })
                : undefined,
            sei: raw.sei
                ? pick<IOlcrtcSei>({
                      fps: posInt(raw.sei.fps),
                      batchSize: posInt(raw.sei.batchSize),
                      fragmentSize: posInt(raw.sei.fragmentSize),
                      ackTimeoutMs: posInt(raw.sei.ackTimeoutMs),
                  })
                : undefined,
            video: raw.video
                ? pick<IOlcrtcVideo>({
                      width: posInt(raw.video.width),
                      height: posInt(raw.video.height),
                      fps: posInt(raw.video.fps),
                      codec:
                          raw.video.codec === 'qrcode' || raw.video.codec === 'tile'
                              ? raw.video.codec
                              : undefined,
                      qrSize: posInt(raw.video.qrSize),
                      qrRecovery: ['low', 'medium', 'high', 'highest'].includes(
                          raw.video.qrRecovery as string,
                      )
                          ? raw.video.qrRecovery
                          : undefined,
                      tileModule: posInt(raw.video.tileModule),
                      tileRs: posInt(raw.video.tileRs),
                  })
                : undefined,
            debug: raw.debug === true ? true : undefined,
        });
    }

    const seen = new Set<string>();
    const keys: IOlcrtcKeyEntry[] = [];
    for (const entry of input.keys ?? []) {
        if (!entry || typeof entry !== 'object' || entry.enabled === false) continue;
        const key = normalizeOlcrtcKey(entry.key);
        const id = str(entry.id);
        if (!key || !id || seen.has(key)) continue;
        seen.add(key);
        keys.push({ id, key });
    }

    return {
        enabled: input.enabled === true,
        instance,
        keys,
        configDir: input.configDir,
    };
}

/** Resolve the transport for a provider and reject pairs upstream does not support. */
export function resolveOlcrtcTransport(instance: IOlcrtcInstance): {
    transport: TOlcrtcTransport | null;
    error: string | null;
} {
    if (!isOlcrtcProvider(instance.provider)) {
        return {
            transport: null,
            error: `olcrtc: unknown provider "${String(instance.provider)}" (supported: ${OLCRTC_PROVIDERS.join(', ')})`,
        };
    }
    const allowed = OLCRTC_PROVIDER_TRANSPORTS[instance.provider];
    const transport = instance.transport ?? allowed[0];
    if (!allowed.includes(transport)) {
        return {
            transport: null,
            error: `olcrtc: transport "${transport}" is not supported by provider "${instance.provider}" (use: ${allowed.join(', ')})`,
        };
    }
    if (instance.provider === 'wbstream' && transport === 'datachannel' && !instance.authToken) {
        return {
            transport: null,
            error: 'olcrtc: wbstream + datachannel needs authToken with publish rights; use vp8channel instead',
        };
    }
    if (instance.provider === 'max' && !instance.authToken) {
        return { transport: null, error: 'olcrtc: provider "max" needs authToken' };
    }
    return { transport, error: null };
}

/** YAML double-quoted scalar. JSON string escaping is a valid subset of YAML's. */
const q = (value: string): string => JSON.stringify(value);

export interface IOlcrtcServerYamlInput {
    instance: IOlcrtcInstance;
    transport: TOlcrtcTransport;
    roomId: string;
    keysFile: string;
    statsListen: string;
}

/** Render the `mode: srv` YAML olcrtc loads (KnownFields(true): only real keys). */
export function buildOlcrtcServerYaml(input: IOlcrtcServerYamlInput): string {
    const { instance, transport, roomId, keysFile, statsListen } = input;
    const lines: string[] = [
        '# Generated by Remnawave X node — do not edit, it is rewritten on every sync.',
        'mode: srv',
    ];
    if (instance.debug) lines.push('debug: true');
    lines.push('auth:', `  provider: ${q(instance.provider)}`);
    if (instance.authToken) lines.push(`  token: ${q(instance.authToken)}`);
    lines.push('room:', `  id: ${q(roomId)}`);
    lines.push('crypto:', `  keys_file: ${q(keysFile)}`);
    lines.push(
        'net:',
        `  transport: ${q(transport)}`,
        `  dns: ${q(instance.dns ?? OLCRTC_DEFAULT_DNS)}`,
    );
    lines.push('stats:', `  listen: ${q(statsListen)}`);
    if (instance.maxSessionDuration) {
        lines.push('lifecycle:', `  max_session_duration: ${q(instance.maxSessionDuration)}`);
    }
    if (instance.dtlsProfile) {
        lines.push('dtls:', `  profile: ${q(instance.dtlsProfile)}`);
    }
    const proxy = instance.socksProxy;
    if (proxy) {
        lines.push('socks:', `  proxy_addr: ${q(proxy.addr)}`, `  proxy_port: ${proxy.port}`);
        if (proxy.user) lines.push(`  proxy_user: ${q(proxy.user)}`);
        if (proxy.user && proxy.pass !== undefined) lines.push(`  proxy_pass: ${q(proxy.pass)}`);
    }

    const section = (name: string, fields: [string, string | number | undefined][]) => {
        const present = fields.filter(([, v]) => v !== undefined);
        if (present.length === 0) return;
        lines.push(`${name}:`);
        for (const [k, v] of present) {
            lines.push(`  ${k}: ${typeof v === 'string' ? q(v) : v}`);
        }
    };
    if (transport === 'vp8channel' && instance.vp8) {
        section('vp8', [
            ['fps', instance.vp8.fps],
            ['batch_size', instance.vp8.batchSize],
        ]);
    }
    if (transport === 'seichannel' && instance.sei) {
        section('sei', [
            ['fps', instance.sei.fps],
            ['batch_size', instance.sei.batchSize],
            ['fragment_size', instance.sei.fragmentSize],
            ['ack_timeout_ms', instance.sei.ackTimeoutMs],
        ]);
    }
    if (transport === 'videochannel' && instance.video) {
        section('video', [
            ['width', instance.video.width],
            ['height', instance.video.height],
            ['fps', instance.video.fps],
            ['codec', instance.video.codec],
            ['qr_size', instance.video.qrSize],
            ['qr_recovery', instance.video.qrRecovery],
            ['tile_module', instance.video.tileModule],
            ['tile_rs', instance.video.tileRs],
        ]);
    }
    return `${lines.join('\n')}\n`;
}

/** Render the `mode: gen` YAML (stdout gets one room id per line). */
export function buildOlcrtcGenYaml(provider: TOlcrtcProvider, dns?: string, amount = 1): string {
    return [
        '# Generated by Remnawave X node (room generation).',
        'mode: gen',
        'auth:',
        `  provider: ${q(provider)}`,
        'net:',
        `  dns: ${q(dns ?? OLCRTC_DEFAULT_DNS)}`,
        'gen:',
        `  amount: ${Math.max(1, Math.floor(amount))}`,
        '',
    ].join('\n');
}

/** crypto.keys_file body: one 64-hex key per line (upstream ReadKeysFile). */
export function buildOlcrtcKeysFile(keys: IOlcrtcKeyEntry[]): string {
    return `${keys.map((k) => k.key).join('\n')}\n`;
}

/** Parse olcrtc's loopback GET /stats JSON ({link, keys:{id:{up,down}}, total}). */
export function parseOlcrtcStats(input: unknown): IOlcrtcStats {
    const num = (value: unknown): number =>
        typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.floor(value) : 0;
    const body = (input && typeof input === 'object' ? input : {}) as Record<string, unknown>;
    const link: TOlcrtcLinkState =
        body.link === 'connecting' || body.link === 'up' || body.link === 'down'
            ? body.link
            : 'unknown';
    const keys: IOlcrtcStats['keys'] = {};
    if (body.keys && typeof body.keys === 'object' && !Array.isArray(body.keys)) {
        for (const [id, value] of Object.entries(body.keys as Record<string, unknown>)) {
            if (!id || !value || typeof value !== 'object') continue;
            const row = value as Record<string, unknown>;
            keys[id] = { up: num(row.up), down: num(row.down) };
        }
    }
    const total = (body.total && typeof body.total === 'object' ? body.total : {}) as Record<
        string,
        unknown
    >;
    return { link, keys, total: { up: num(total.up), down: num(total.down) } };
}

/**
 * Join /stats key ids back to the panel ids. rx = bytes the server received
 * from the client (olcrtc "up"), tx = bytes it sent to the client ("down") —
 * the same direction convention as /node/awg/traffic. Keys that are synced
 * but never paired are reported with zeros so the panel sees every key.
 */
export function olcrtcTrafficFromStats(
    stats: IOlcrtcStats,
    keys: IOlcrtcKeyEntry[],
): IOlcrtcKeyTraffic[] {
    return keys.map((entry) => {
        const keyId = olcrtcKeyId(entry.key);
        const row = stats.keys[keyId];
        return { id: entry.id, keyId, rxBytes: row?.up ?? 0, txBytes: row?.down ?? 0 };
    });
}

/** Strip the Go log timestamp ("2006/01/02 15:04:05 ") from an olcrtc log line. */
export function stripOlcrtcLogPrefix(line: string): string {
    return line.replace(/^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}(\.\d+)? /, '').trim();
}

/**
 * The last log record olcrtc wrote to stderr, with continuation lines (e.g. a
 * multi-line JSON error body) folded in, the timestamp stripped and the
 * version banner skipped. Truncated to 300 characters.
 */
export function lastOlcrtcLogRecord(stderr: string): string {
    const stamp = /^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}(\.\d+)? /;
    const records: string[] = [];
    for (const line of stderr.split('\n')) {
        if (stamp.test(line) || records.length === 0) {
            records.push(stripOlcrtcLogPrefix(line));
        } else {
            records[records.length - 1] += ` ${line.trim()}`;
        }
    }
    const meaningful = records
        .map((r) => r.replace(/\s+/g, ' ').trim())
        .filter((r) => r !== '' && !/^olcrtc v\S+$/.test(r));
    const last = meaningful[meaningful.length - 1] ?? '';
    return last.length > 300 ? `${last.slice(0, 297)}...` : last;
}

/** `mode: gen` writes one room id per stdout line; logs go to stderr. */
export function parseOlcrtcGenOutput(stdout: string): string[] {
    return stdout
        .split('\n')
        .map((line) => line.trim())
        .filter((line) => line !== '' && !line.startsWith('#'));
}

/** salutejazz room ids are "<code>:<password>". */
export function isSaluteJazzRoomId(roomId: string): boolean {
    return /^[^\s:]+:[^\s:]+$/.test(roomId);
}

/** vkcalls room.id is https://vk.com|vk.ru/call/join/<id> (upstream canonicalLink). */
export function canonicalVkCallsLink(raw: string): string | null {
    let u: URL;
    try {
        u = new URL(raw.trim());
    } catch {
        return null;
    }
    if (u.protocol !== 'https:' || (u.hostname !== 'vk.com' && u.hostname !== 'vk.ru')) return null;
    if (u.username || u.password || u.port || u.search || u.hash) return null;
    const parts = u.pathname.replace(/^\/+|\/+$/g, '').split('/');
    if (parts.length !== 3 || parts[0] !== 'call' || parts[1] !== 'join' || !parts[2]) return null;
    return `https://${u.hostname}/call/join/${parts[2]}`;
}

/** Normalize "host", "https://host" or "https://host/" to a bare Jitsi hostname. */
export function normalizeJitsiHost(raw: string): string | null {
    const value = raw.trim();
    if (!value) return null;
    let host: string;
    try {
        host = new URL(/^https?:\/\//i.test(value) ? value : `https://${value}`).hostname;
    } catch {
        return null;
    }
    return /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host) ? host.toLowerCase() : null;
}

const ROOM_ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789';

/** Random lowercase room name; Jitsi MUC lowercases names, so avoid upper case. */
export function randomJitsiRoomName(length = 24): string {
    const bytes = randomBytes(length);
    let out = '';
    for (let i = 0; i < length; i++) {
        out += ROOM_ALPHABET[bytes[i] % ROOM_ALPHABET.length];
    }
    return `rx${out}`;
}

/** A fresh jitsi room.id: https://<instance>/<random>. */
export function generateJitsiRoomId(instance?: string): string {
    const host = normalizeJitsiHost(instance ?? '') ?? OLCRTC_DEFAULT_JITSI_INSTANCE;
    return `https://${host}/${randomJitsiRoomName()}`;
}

/** Light shape check of a room id against its provider before handing it to olcrtc. */
export function validateOlcrtcRoomId(provider: TOlcrtcProvider, roomId: string): string | null {
    if (!roomId || /\s/.test(roomId)) return 'olcrtc: room id is empty or has whitespace';
    if (provider === 'salutejazz' && !isSaluteJazzRoomId(roomId)) {
        return 'olcrtc: salutejazz room id must be "<code>:<password>"';
    }
    if (provider === 'vkcalls' && !canonicalVkCallsLink(roomId)) {
        return 'olcrtc: vkcalls room id must be https://vk.com/call/join/<id>';
    }
    if (provider === 'jitsi') {
        const m = /^(?:https:\/\/)?([^/]+)\/([^/?#]+)$/.exec(roomId);
        if (!m || !normalizeJitsiHost(m[1])) {
            return 'olcrtc: jitsi room id must be https://<host>/<room>';
        }
    }
    return null;
}
