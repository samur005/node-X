import { describe, expect, test } from 'bun:test';
import { createServer } from 'node:net';

import { buildSingboxConfig } from './singbox.config';
import { checkTcpPortFree } from './singbox.port';
import {
    ANYTLS_DEFAULT_LISTEN_PORT,
    sanitizeSingboxSyncRequest,
    validateListenPort,
} from './singbox.types';

const users = [{ name: 'alice', password: 'secret' }];

function anytlsPayload(overrides: Record<string, unknown> = {}) {
    return {
        enabled: true,
        anytls: {
            listen: '0.0.0.0',
            listenPort: ANYTLS_DEFAULT_LISTEN_PORT,
            users,
            tls: {
                enabled: true as const,
                serverName: 'de.example.com',
                certificatePath: '/var/lib/remnawave/singbox/anytls-cert.pem',
                keyPath: '/var/lib/remnawave/singbox/anytls-key.pem',
            },
            ...overrides,
        },
    };
}

describe('sing-box config generation', () => {
    test('emits one anytls inbound and a direct outbound, never on :443', () => {
        expect(validateListenPort(443)).toMatch(/reserved for Xray/);
        expect(validateListenPort(56010)).toBeNull();

        const { config, error } = buildSingboxConfig(sanitizeSingboxSyncRequest(anytlsPayload()));
        expect(error).toBeNull();
        const inbounds = config.inbounds as Record<string, unknown>[];
        expect(inbounds).toHaveLength(1);
        expect(inbounds[0]).toMatchObject({
            type: 'anytls',
            tag: 'anytls-in',
            listen: '0.0.0.0',
            listen_port: 56010,
        });
        expect(inbounds[0].users).toEqual(users);
        expect(inbounds[0].padding_scheme[0]).toBe('stop=8');
        const tls = inbounds[0].tls as Record<string, unknown>;
        expect(tls.enabled).toBe(true);
        expect(tls.server_name).toBe('de.example.com');
        expect(tls.certificate_path).toBe('/var/lib/remnawave/singbox/anytls-cert.pem');
        expect(tls.alpn).toEqual(['h2', 'http/1.1']);
        expect(JSON.stringify(config)).not.toContain('mieru');
        expect(JSON.stringify(config)).not.toContain('naive');
        expect((config.outbounds as { type: string }[])[0].type).toBe('direct');
    });

    test('rejects port 443 and refuses to start with no inbound', () => {
        const bad = buildSingboxConfig(
            sanitizeSingboxSyncRequest(
                anytlsPayload({
                    listenPort: 443,
                }),
            ),
        );
        expect(bad.error).toMatch(/reserved for Xray/);
        const empty = buildSingboxConfig({ enabled: true, anytls: null });
        expect(empty.error).toMatch(/no sing-box inbounds/);
    });

    test('uses supervisor-written PEM paths when they are supplied', () => {
        const { config, error } = buildSingboxConfig(
            sanitizeSingboxSyncRequest(
                anytlsPayload({
                    tls: { enabled: true, certificate: 'CERT', key: 'KEY' },
                }),
            ),
            {
                certificatePath: '/tmp/anytls-cert.pem',
                keyPath: '/tmp/anytls-key.pem',
            },
        );
        expect(error).toBeNull();
        const tls = (config.inbounds as Record<string, unknown>[])[0].tls as Record<
            string,
            unknown
        >;
        expect(tls.certificate_path).toBe('/tmp/anytls-cert.pem');
        expect(tls.key_path).toBe('/tmp/anytls-key.pem');
        expect(tls.certificate).toBeUndefined();
        expect(tls.key).toBeUndefined();
    });

    test('drops users that are missing a name or password', () => {
        const sanitized = sanitizeSingboxSyncRequest(
            anytlsPayload({
                users: [
                    { name: 'alice', password: 'secret' },
                    { name: '', password: 'x' },
                    { name: 'bob' },
                ],
            }),
        );
        expect(sanitized.anytls?.users).toEqual([{ name: 'alice', password: 'secret' }]);
    });
});

describe('TCP port conflict', () => {
    test('fails clearly when the chosen port is already taken', async () => {
        const server = createServer();
        await new Promise<void>((resolve, reject) => {
            server.once('error', reject);
            server.listen(0, '127.0.0.1', () => resolve());
        });
        const address = server.address();
        if (!address || typeof address === 'string') {
            server.close();
            throw new Error('expected a TCP address');
        }
        try {
            await expect(checkTcpPortFree(address.port, '127.0.0.1')).rejects.toThrow(
                `TCP port ${address.port} is already in use`,
            );
        } finally {
            await new Promise<void>((resolve) => server.close(() => resolve()));
        }
    });
});
