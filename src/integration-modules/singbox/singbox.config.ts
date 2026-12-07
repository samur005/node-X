/**
 * Build an official sing-box config.json from a panel sync request.
 * AnyTLS and naive are inbounds of the same file. Combined work is
 * AGPL-3.0-only.
 */

import {
    DEFAULT_ANYTLS_ALPN,
    DEFAULT_ANYTLS_PADDING_SCHEME,
    DEFAULT_NAIVE_SELF_SIGNED_SNI,
    DEFAULT_SELF_SIGNED_SNI,
    type ISingboxAnytlsInbound,
    type ISingboxNaiveInbound,
    type ISingboxSidecarConfig,
    validateListenPort,
    validateNaiveListenPort,
} from './singbox.types';

export const ANYTLS_INBOUND_TAG = 'anytls-in';
export const NAIVE_INBOUND_TAG = 'naive-in';

/**
 * AnyTLS user names are written to sing-box with this prefix. AnyTLS
 * authenticates by password only, so the name is just the stats/log label;
 * the prefix keeps a panel user's AnyTLS and naive counters apart (naive
 * usernames are the basic-auth login and stay as they are).
 */
export const ANYTLS_STATS_USER_PREFIX = 'anytls:';

export interface ISingboxStatsOptions {
    /** Loopback host:port of the V2Ray API (gRPC). */
    listen: string;
}

export interface ISingboxWrittenTlsPaths {
    certificatePath: string;
    keyPath: string;
}

export type ISingboxWrittenNaiveTlsPaths = ISingboxWrittenTlsPaths;

export interface ISingboxConfigBuild {
    config: Record<string, unknown>;
    error: string | null;
}

export function buildSingboxConfig(
    request: ISingboxSidecarConfig,
    tlsPaths?: ISingboxWrittenTlsPaths,
    naiveTlsPaths?: ISingboxWrittenNaiveTlsPaths,
    stats?: ISingboxStatsOptions,
): ISingboxConfigBuild {
    const inbounds: Record<string, unknown>[] = [];
    const extra: Record<string, unknown> = {};

    if (request.anytls) {
        const built = buildAnytlsInbound(request.anytls, tlsPaths);
        if (built.error) {
            return { config: emptyConfig(), error: built.error };
        }
        inbounds.push(built.inbound);
    }

    if (request.naive) {
        const built = buildNaiveInbound(request.naive, naiveTlsPaths);
        if (built.error) {
            return { config: emptyConfig(), error: built.error };
        }
        inbounds.push(built.inbound);
    }

    // A client of either inbound could otherwise ask the node itself, or the
    // node's private network, to open a connection ("direct" would allow it):
    // resolve the destination first, then reject private and loopback
    // addresses. Scoped to our own inbound tags.
    const guardedTags = inbounds.map((item) => String(item.tag));
    if (guardedTags.length > 0) {
        extra.dns = { servers: [{ type: 'local', tag: 'local' }] };
        extra.route = {
            rules: [
                { inbound: guardedTags, action: 'resolve' },
                { inbound: guardedTags, ip_is_private: true, action: 'reject' },
            ],
            default_domain_resolver: 'local',
        };
    }

    // Per-user byte counters (official V2Ray API stats, needs a sing-box
    // built with with_v2ray_api). Only our own user names are counted.
    const statsUsers = singboxStatsUserNames(inbounds);
    if (stats && statsUsers.length > 0) {
        extra.experimental = {
            v2ray_api: {
                listen: stats.listen,
                stats: {
                    enabled: true,
                    users: statsUsers,
                },
            },
        };
    }

    return {
        config: {
            log: {
                level: 'info',
                timestamp: true,
            },
            ...extra,
            inbounds,
            outbounds: [
                {
                    type: 'direct',
                    tag: 'direct',
                },
            ],
        },
        error: inbounds.length === 0 ? 'no sing-box inbounds to start' : null,
    };
}

/** Every user name of our inbounds, as sing-box sets metadata.User. */
export function singboxStatsUserNames(inbounds: Record<string, unknown>[]): string[] {
    const names = new Set<string>();
    for (const inbound of inbounds) {
        const users = Array.isArray(inbound.users)
            ? (inbound.users as Record<string, unknown>[])
            : [];
        for (const user of users) {
            const name = inbound.type === 'naive' ? user.username : user.name;
            if (typeof name === 'string' && name.length > 0) {
                names.add(name);
            }
        }
    }
    return [...names].sort();
}

function emptyConfig(): Record<string, unknown> {
    return {
        log: { level: 'info', timestamp: true },
        inbounds: [],
        outbounds: [{ type: 'direct', tag: 'direct' }],
    };
}

function buildAnytlsInbound(
    inbound: ISingboxAnytlsInbound,
    tlsPaths?: ISingboxWrittenTlsPaths,
): { inbound: Record<string, unknown>; error: string | null } {
    const portError = validateListenPort(inbound.listenPort);
    if (portError) {
        return { inbound: {}, error: portError };
    }
    const listen = inbound.listen.trim() || '0.0.0.0';
    const padding =
        inbound.paddingScheme && inbound.paddingScheme.length > 0
            ? inbound.paddingScheme
            : [...DEFAULT_ANYTLS_PADDING_SCHEME];
    const alpn =
        inbound.tls.alpn && inbound.tls.alpn.length > 0
            ? inbound.tls.alpn
            : [...DEFAULT_ANYTLS_ALPN];
    const certificatePath = tlsPaths?.certificatePath || inbound.tls.certificatePath;
    const keyPath = tlsPaths?.keyPath || inbound.tls.keyPath;
    if (!certificatePath || !keyPath) {
        return {
            inbound: {},
            error: 'AnyTLS requires a TLS certificate and key (PEM, node-local files, or self-signed)',
        };
    }

    const tls: Record<string, unknown> = {
        enabled: true,
        certificate_path: certificatePath,
        key_path: keyPath,
        alpn,
    };
    const serverName = inbound.tls.serverName?.trim() || DEFAULT_SELF_SIGNED_SNI;
    if (serverName) {
        tls.server_name = serverName;
    }

    return {
        inbound: {
            type: 'anytls',
            tag: ANYTLS_INBOUND_TAG,
            listen,
            listen_port: inbound.listenPort,
            users: inbound.users.map((user) => ({
                name: `${ANYTLS_STATS_USER_PREFIX}${user.name}`,
                password: user.password,
            })),
            padding_scheme: padding,
            tls,
        },
        error: null,
    };
}

function buildNaiveInbound(
    inbound: ISingboxNaiveInbound,
    tlsPaths?: ISingboxWrittenNaiveTlsPaths,
): { inbound: Record<string, unknown>; error: string | null } {
    const portError = validateNaiveListenPort(inbound.listenPort);
    if (portError) {
        return { inbound: {}, error: portError };
    }
    if (inbound.users.length === 0) {
        return { inbound: {}, error: 'naive requires at least one user' };
    }
    const certificatePath = tlsPaths?.certificatePath || inbound.tls.certificatePath;
    const keyPath = tlsPaths?.keyPath || inbound.tls.keyPath;
    if (!certificatePath || !keyPath) {
        return {
            inbound: {},
            error: 'naive requires a TLS certificate and key (PEM, node-local files, or self-signed)',
        };
    }

    const tls: Record<string, unknown> = {
        enabled: true,
        certificate_path: certificatePath,
        key_path: keyPath,
    };
    if (inbound.tls.alpn && inbound.tls.alpn.length > 0) {
        tls.alpn = inbound.tls.alpn;
    }
    tls.server_name = inbound.tls.serverName?.trim() || DEFAULT_NAIVE_SELF_SIGNED_SNI;

    const out: Record<string, unknown> = {
        type: 'naive',
        tag: NAIVE_INBOUND_TAG,
        listen: inbound.listen.trim() || '0.0.0.0',
        listen_port: inbound.listenPort,
    };
    // sing-box: both networks when `network` is omitted.
    if (inbound.network === 'tcp' || inbound.network === 'udp') {
        out.network = inbound.network;
    }
    out.users = inbound.users.map((user) => ({
        username: user.name,
        password: user.password,
    }));
    if (inbound.quicCongestionControl) {
        out.quic_congestion_control = inbound.quicCongestionControl;
    }
    out.tls = tls;
    return { inbound: out, error: null };
}
