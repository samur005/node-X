/**
 * Remnawave X sing-box integration types.
 * Combined work is AGPL-3.0-only. Field names follow sing-box
 * option.AnyTLSInboundOptions and the backend-X node contract.
 *
 * AnyTLS and naive share ONE official sing-box process (mieru is the
 * official mita binary and TrustTunnel will be its own official binary,
 * neither is a section on this payload).
 */

export const SINGBOX_INTEGRATION_KEY = 'singbox' as const;

export const ANYTLS_DEFAULT_LISTEN_PORT = 56010;

export const SINGBOX_RESERVED_LISTEN_PORTS = {
    anytls: 56010,
    mieru: 56011,
    naive: 56012,
} as const;

export const ANYTLS_FORBIDDEN_LISTEN_PORTS: readonly number[] = [443];

export const NAIVE_DEFAULT_LISTEN_PORT = 56012;

export const NAIVE_FORBIDDEN_LISTEN_PORTS: readonly number[] = [443];

export const DEFAULT_NAIVE_LISTEN = '0.0.0.0';

export const DEFAULT_NAIVE_SELF_SIGNED_SNI = 'naive.remnawave';

/** sing-box naive inbound `network`: tcp = HTTP/2, udp = HTTP/3 (QUIC), both = both on one port. */
export const NAIVE_NETWORKS = ['both', 'tcp', 'udp'] as const;
export type TNaiveNetwork = (typeof NAIVE_NETWORKS)[number];

/** sing-box >= 1.13 naive inbound `quic_congestion_control`. */
export const NAIVE_QUIC_CONGESTION_CONTROLS = ['bbr', 'cubic', 'reno'] as const;
export type TNaiveQuicCongestionControl = (typeof NAIVE_QUIC_CONGESTION_CONTROLS)[number];

export const DEFAULT_ANYTLS_LISTEN = '0.0.0.0';

export const DEFAULT_ANYTLS_ALPN = ['h2', 'http/1.1'] as const;

export const DEFAULT_ANYTLS_PADDING_SCHEME: readonly string[] = [
    'stop=8',
    '0=30-30',
    '1=100-400',
    '2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000',
    '3=9-9,500-1000',
    '4=500-1000',
    '5=500-1000',
    '6=500-1000',
    '7=500-1000',
];

export const DEFAULT_SELF_SIGNED_SNI = 'anytls.remnawave';

export interface ISingboxAnytlsUser {
    name: string;
    password: string;
}

export interface ISingboxTls {
    enabled: true;
    serverName?: string;
    alpn?: string[];
    certificate?: string;
    key?: string;
    certificatePath?: string;
    keyPath?: string;
    /**
     * naive and AnyTLS: find an existing certificate on the node for serverName /
     * autoDomains (certbot, acme.sh, Caddy, ...). No self-signed fallback.
     */
    auto?: boolean;
    autoDomains?: string[];
}

export type ISingboxAnytlsTls = ISingboxTls;

export interface ISingboxAnytlsInbound {
    listen: string;
    listenPort: number;
    users: ISingboxAnytlsUser[];
    paddingScheme?: string[];
    tls: ISingboxTls;
}

export interface ISingboxNaiveUser {
    name: string;
    password: string;
}

export interface ISingboxNaiveInbound {
    listen: string;
    listenPort: number;
    network: TNaiveNetwork;
    users: ISingboxNaiveUser[];
    quicCongestionControl?: TNaiveQuicCongestionControl;
    tls: ISingboxTls;
}

export interface ISingboxSidecarConfig {
    enabled: boolean;
    anytls: ISingboxAnytlsInbound | null;
    /** Optional so a panel that predates naive keeps working. */
    naive?: ISingboxNaiveInbound | null;
}

export interface ISingboxAnytlsInboundStatus {
    listenPort: number;
    users: number;
    tls: boolean;
    /** tls.auto: the certificate found on the node. */
    certificate?: ISingboxCertificateStatus;
    error?: string;
}

export interface ISingboxCertificateStatus {
    source: 'auto';
    certificatePath: string;
    keyPath: string;
    domain: string;
    wildcard: boolean;
    /** 'sni' | 'autoDomains' | 'fallback' (see TAutoCertSelectedBy). */
    selectedBy: 'sni' | 'autoDomains' | 'fallback';
    notAfter: string;
    subject: string;
    issuer: string;
}

export interface ISingboxNaiveInboundStatus {
    listenPort: number;
    network: TNaiveNetwork;
    users: number;
    tls: boolean;
    certificate?: ISingboxCertificateStatus;
    error?: string;
}

export interface ISingboxStatus {
    supported: boolean;
    enabled: boolean;
    running: boolean;
    pid: number;
    uptime: number;
    binary: string;
    binaryFound: boolean;
    version?: string;
    egress: 'direct';
    inbounds: {
        anytls?: ISingboxAnytlsInboundStatus;
        naive?: ISingboxNaiveInboundStatus;
    };
    error?: string;
    lastExit?: string;
    logs: string[];
}

export function isForbiddenListenPort(port: number): boolean {
    return ANYTLS_FORBIDDEN_LISTEN_PORTS.includes(port);
}

export function validateListenPort(port: number): string | null {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return `listen port ${port} is out of range`;
    }
    if (isForbiddenListenPort(port)) {
        return `TCP port ${port} is reserved for Xray and cannot be used for AnyTLS`;
    }
    return null;
}

export function validateNaiveListenPort(port: number): string | null {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return `listen port ${port} is out of range`;
    }
    if (NAIVE_FORBIDDEN_LISTEN_PORTS.includes(port)) {
        return `port ${port} is reserved for Xray and cannot be used for naive`;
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

function asNumber(value: unknown, fallback: number): number {
    return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function asStringArray(value: unknown): string[] | undefined {
    if (!Array.isArray(value)) {
        return undefined;
    }
    const items = value.filter((item): item is string => typeof item === 'string');
    return items;
}

function sanitizeUsers(value: unknown): ISingboxAnytlsUser[] {
    if (!Array.isArray(value)) {
        return [];
    }
    const users: ISingboxAnytlsUser[] = [];
    for (const item of value) {
        const row = asRecord(item);
        if (!row) {
            continue;
        }
        const name = asString(row.name).trim();
        const password = asString(row.password);
        if (!name || !password) {
            continue;
        }
        users.push({ name, password });
    }
    return users;
}

function sanitizeTls(value: unknown): ISingboxTls {
    const row = asRecord(value) ?? {};
    const alpn = asStringArray(row.alpn);
    const tls: ISingboxTls = { enabled: true };
    const serverName = asString(row.serverName).trim();
    if (serverName) {
        tls.serverName = serverName;
    }
    if (alpn && alpn.length > 0) {
        tls.alpn = alpn;
    }
    const certificate = asString(row.certificate).trim();
    const key = asString(row.key).trim();
    if (certificate) {
        tls.certificate = certificate;
    }
    if (key) {
        tls.key = key;
    }
    const certificatePath = asString(row.certificatePath).trim();
    const keyPath = asString(row.keyPath).trim();
    if (certificatePath) {
        tls.certificatePath = certificatePath;
    }
    if (keyPath) {
        tls.keyPath = keyPath;
    }
    if (row.auto === true) {
        tls.auto = true;
        const domains = (asStringArray(row.autoDomains) ?? [])
            .map((item) => item.trim())
            .filter(Boolean)
            .slice(0, 16);
        if (domains.length > 0) {
            tls.autoDomains = [...new Set(domains)];
        }
    }
    return tls;
}

export function sanitizeAnytlsInbound(value: unknown): ISingboxAnytlsInbound | null {
    const row = asRecord(value);
    if (!row) {
        return null;
    }
    const listen = asString(row.listen, DEFAULT_ANYTLS_LISTEN).trim() || DEFAULT_ANYTLS_LISTEN;
    const listenPort = asNumber(row.listenPort, ANYTLS_DEFAULT_LISTEN_PORT);
    const paddingScheme = asStringArray(row.paddingScheme);
    return {
        listen,
        listenPort,
        users: sanitizeUsers(row.users),
        paddingScheme:
            paddingScheme && paddingScheme.length > 0
                ? paddingScheme
                : [...DEFAULT_ANYTLS_PADDING_SCHEME],
        tls: sanitizeTls(row.tls),
    };
}

export function sanitizeNaiveInbound(value: unknown): ISingboxNaiveInbound | null {
    const row = asRecord(value);
    if (!row) {
        return null;
    }
    const listen = asString(row.listen, DEFAULT_NAIVE_LISTEN).trim() || DEFAULT_NAIVE_LISTEN;
    const listenPort = asNumber(row.listenPort, NAIVE_DEFAULT_LISTEN_PORT);
    const network = NAIVE_NETWORKS.find((item) => item === asString(row.network).trim());
    const congestion = NAIVE_QUIC_CONGESTION_CONTROLS.find(
        (item) => item === asString(row.quicCongestionControl).trim(),
    );
    const inbound: ISingboxNaiveInbound = {
        listen,
        listenPort,
        network: network ?? 'both',
        users: sanitizeUsers(row.users),
        tls: sanitizeTls(row.tls),
    };
    if (congestion) {
        inbound.quicCongestionControl = congestion;
    }
    return inbound;
}

export function sanitizeSingboxSyncRequest(value: unknown): ISingboxSidecarConfig {
    const row = asRecord(value) ?? {};
    return {
        enabled: Boolean(row.enabled),
        anytls: sanitizeAnytlsInbound(row.anytls),
        naive: sanitizeNaiveInbound(row.naive),
    };
}

export function hasActiveInbounds(config: ISingboxSidecarConfig): boolean {
    return Boolean(config.anytls) || Boolean(config.naive);
}
