/**
 * Remnawave X mieru integration types.
 * Combined work is AGPL-3.0-only. The server side is the official
 * enfein/mieru `mita` binary (GPL-3.0), run unmodified as its own process;
 * field names here follow the panel contract, and mieru.config.ts maps them
 * onto mita's ServerConfig JSON (pkg/appctl/proto/servercfg.proto).
 */

export const MIERU_INTEGRATION_KEY = 'mieru' as const;

export const MIERU_DEFAULT_LISTEN_PORT = 56011;

/** 443 belongs to Xray on every Remnawave X node. */
export const MIERU_FORBIDDEN_LISTEN_PORTS: readonly number[] = [443];

export const MIERU_TRANSPORTS = ['TCP', 'UDP'] as const;
export type TMieruTransport = (typeof MIERU_TRANSPORTS)[number];

/** mita refuses longer names and raw passwords (appctlcommon). */
export const MIERU_MAX_NAME_BYTES = 64;
export const MIERU_MAX_PASSWORD_BYTES = 64;

export const MIERU_MTU_MIN = 1280;
export const MIERU_MTU_MAX = 1500;

export interface IMieruUser {
    name: string;
    password: string;
}

/**
 * The traffic pattern mita and every client must share. Only the two
 * implicit knobs are exposed: a seed that derives a stable pattern, and
 * unlockAll. The panel encodes the same values into the mierus:// link.
 */
export interface IMieruTrafficPattern {
    seed: number;
    unlockAll?: boolean;
}

export interface IMieruSidecarConfig {
    enabled: boolean;
    listen: string;
    listenPort: number;
    transport: TMieruTransport;
    users: IMieruUser[];
    mtu?: number;
    userHintIsMandatory?: boolean;
    trafficPattern?: IMieruTrafficPattern;
}

export interface IMieruStatus {
    supported: boolean;
    enabled: boolean;
    running: boolean;
    pid: number;
    uptime: number;
    binary: string;
    binaryFound: boolean;
    version?: string;
    egress: 'direct';
    listenPort: number;
    transport: TMieruTransport;
    users: number;
    error?: string;
    lastExit?: string;
    logs: string[];
}

export function disabledMieruConfig(): IMieruSidecarConfig {
    return {
        enabled: false,
        listen: '',
        listenPort: MIERU_DEFAULT_LISTEN_PORT,
        transport: 'TCP',
        users: [],
    };
}

export function validateMieruListenPort(port: number, transport: TMieruTransport): string | null {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return `listen port ${port} is out of range`;
    }
    if (MIERU_FORBIDDEN_LISTEN_PORTS.includes(port)) {
        return `port ${port} is reserved for Xray and cannot be used for mieru (${transport})`;
    }
    return null;
}

function asRecord(value: unknown): Record<string, unknown> | null {
    return typeof value === 'object' && value !== null && !Array.isArray(value)
        ? (value as Record<string, unknown>)
        : null;
}

function asString(value: unknown, fallback = ''): string {
    return typeof value === 'string' ? value : fallback;
}

function asInt(value: unknown): number | undefined {
    return typeof value === 'number' && Number.isInteger(value) ? value : undefined;
}

/** Same rule as 3s-ui MieruTransport: UDP when it says so, TCP otherwise. */
export function normalizeMieruTransport(value: unknown): TMieruTransport {
    return typeof value === 'string' && value.toUpperCase() === 'UDP' ? 'UDP' : 'TCP';
}

function byteLength(value: string): number {
    return Buffer.byteLength(value, 'utf8');
}

function sanitizeUsers(value: unknown): IMieruUser[] {
    if (!Array.isArray(value)) {
        return [];
    }
    const seen = new Set<string>();
    const users: IMieruUser[] = [];
    for (const item of value) {
        const row = asRecord(item);
        if (!row) {
            continue;
        }
        const name = asString(row.name).trim();
        const password = asString(row.password);
        if (!name || !password || seen.has(name)) {
            continue;
        }
        if (byteLength(name) > MIERU_MAX_NAME_BYTES) {
            continue;
        }
        if (byteLength(password) > MIERU_MAX_PASSWORD_BYTES) {
            continue;
        }
        seen.add(name);
        users.push({ name, password });
    }
    return users;
}

function sanitizeTrafficPattern(value: unknown): IMieruTrafficPattern | undefined {
    const row = asRecord(value);
    if (!row) {
        return undefined;
    }
    const seed = asInt(row.seed);
    if (seed === undefined || seed < -2147483648 || seed > 2147483647) {
        return undefined;
    }
    const pattern: IMieruTrafficPattern = { seed };
    if (row.unlockAll === true) {
        pattern.unlockAll = true;
    }
    return pattern;
}

export function sanitizeMieruSyncRequest(value: unknown): IMieruSidecarConfig {
    const row = asRecord(value);
    if (!row) {
        return disabledMieruConfig();
    }
    const listenPort = asInt(row.listenPort) ?? MIERU_DEFAULT_LISTEN_PORT;
    const config: IMieruSidecarConfig = {
        enabled: row.enabled === true,
        listen: asString(row.listen).trim(),
        listenPort,
        transport: normalizeMieruTransport(row.transport),
        users: sanitizeUsers(row.users),
    };
    const mtu = asInt(row.mtu);
    if (mtu !== undefined && mtu > 0) {
        config.mtu = mtu;
    }
    if (row.userHintIsMandatory === true) {
        config.userHintIsMandatory = true;
    }
    const trafficPattern = sanitizeTrafficPattern(row.trafficPattern);
    if (trafficPattern) {
        config.trafficPattern = trafficPattern;
    }
    return config;
}
