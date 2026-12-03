/**
 * Build an official sing-box config.json from a panel sync request.
 * Only AnyTLS is emitted in this phase; mieru and naive will be extra
 * inbounds in the same file later. Combined work is AGPL-3.0-only.
 */

import {
    DEFAULT_ANYTLS_ALPN,
    DEFAULT_ANYTLS_PADDING_SCHEME,
    DEFAULT_SELF_SIGNED_SNI,
    type ISingboxAnytlsInbound,
    type ISingboxSidecarConfig,
    validateListenPort,
} from './singbox.types';

export interface ISingboxWrittenTlsPaths {
    certificatePath: string;
    keyPath: string;
}

export interface ISingboxConfigBuild {
    config: Record<string, unknown>;
    error: string | null;
}

export function buildSingboxConfig(
    request: ISingboxSidecarConfig,
    tlsPaths?: ISingboxWrittenTlsPaths,
): ISingboxConfigBuild {
    const inbounds: Record<string, unknown>[] = [];

    if (request.anytls) {
        const built = buildAnytlsInbound(request.anytls, tlsPaths);
        if (built.error) {
            return { config: emptyConfig(), error: built.error };
        }
        inbounds.push(built.inbound);
    }

    // Reserved: push mieru / naive inbounds here when those sections land.

    return {
        config: {
            log: {
                level: 'info',
                timestamp: true,
            },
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
            tag: 'anytls-in',
            listen,
            listen_port: inbound.listenPort,
            users: inbound.users.map((user) => ({
                name: user.name,
                password: user.password,
            })),
            padding_scheme: padding,
            tls,
        },
        error: null,
    };
}
