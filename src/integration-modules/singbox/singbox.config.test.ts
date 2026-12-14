import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { describe, it } from 'node:test';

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
    it('emits one anytls inbound and a direct outbound, never on :443', () => {
        assert.match(validateListenPort(443) ?? '', /reserved for Xray/);
        assert.equal(validateListenPort(56010), null);

        const { config, error } = buildSingboxConfig(sanitizeSingboxSyncRequest(anytlsPayload()));
        assert.equal(error, null);
        const inbounds = config.inbounds as Record<string, unknown>[];
        assert.equal(inbounds.length, 1);
        assert.deepEqual(
            {
                type: inbounds[0].type,
                tag: inbounds[0].tag,
                listen: inbounds[0].listen,
                listen_port: inbounds[0].listen_port,
            },
            {
                type: 'anytls',
                tag: 'anytls-in',
                listen: '0.0.0.0',
                listen_port: 56010,
            },
        );
        // AnyTLS auth is password-only; the name is the stats label (see singbox.stats.ts).
        assert.deepEqual(inbounds[0].users, [{ name: 'anytls:alice', password: 'secret' }]);
        assert.equal(config.experimental, undefined);
        assert.equal((inbounds[0].padding_scheme as string[])[0], 'stop=8');
        const tls = inbounds[0].tls as Record<string, unknown>;
        assert.equal(tls.enabled, true);
        assert.equal(tls.server_name, 'de.example.com');
        assert.equal(tls.certificate_path, '/var/lib/remnawave/singbox/anytls-cert.pem');
        assert.deepEqual(tls.alpn, ['h2', 'http/1.1']);
        assert.ok(!JSON.stringify(config).includes('mieru'));
        assert.ok(!JSON.stringify(config).includes('naive'));
        assert.equal((config.outbounds as { type: string }[])[0].type, 'direct');
    });

    it('rejects port 443 and refuses to start with no inbound', () => {
        const bad = buildSingboxConfig(
            sanitizeSingboxSyncRequest(
                anytlsPayload({
                    listenPort: 443,
                }),
            ),
        );
        assert.match(bad.error ?? '', /reserved for Xray/);
        const empty = buildSingboxConfig({ enabled: true, anytls: null });
        assert.match(empty.error ?? '', /no sing-box inbounds/);
    });

    it('uses supervisor-written PEM paths when they are supplied', () => {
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
        assert.equal(error, null);
        const tls = (config.inbounds as Record<string, unknown>[])[0].tls as Record<
            string,
            unknown
        >;
        assert.equal(tls.certificate_path, '/tmp/anytls-cert.pem');
        assert.equal(tls.key_path, '/tmp/anytls-key.pem');
        assert.equal(tls.certificate, undefined);
        assert.equal(tls.key, undefined);
    });

    it('drops users that are missing a name or password', () => {
        const sanitized = sanitizeSingboxSyncRequest(
            anytlsPayload({
                users: [
                    { name: 'alice', password: 'secret' },
                    { name: '', password: 'x' },
                    { name: 'bob' },
                ],
            }),
        );
        assert.deepEqual(sanitized.anytls?.users, [{ name: 'alice', password: 'secret' }]);
    });
});

describe('TCP port conflict', () => {
    it('fails clearly when the chosen port is already taken', async () => {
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
            await assert.rejects(checkTcpPortFree(address.port, '127.0.0.1'), {
                message: `TCP port ${address.port} is already in use`,
            });
        } finally {
            await new Promise<void>((resolve) => server.close(() => resolve()));
        }
    });
});
