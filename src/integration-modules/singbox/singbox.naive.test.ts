import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';

import { materializeNaiveTls } from './singbox.certs';
import { buildSingboxConfig } from './singbox.config';
import { checkUdpPortFree } from './singbox.port';
import { SingboxSupervisorService } from './singbox.supervisor';
import {
    NAIVE_DEFAULT_LISTEN_PORT,
    sanitizeSingboxSyncRequest,
    validateNaiveListenPort,
} from './singbox.types';

const users = [{ name: 'alice', password: 'p@ss w0rd' }];

function naivePayload(overrides: Record<string, unknown> = {}) {
    return {
        enabled: true,
        anytls: null,
        naive: {
            listen: '0.0.0.0',
            listenPort: NAIVE_DEFAULT_LISTEN_PORT,
            network: 'both',
            users,
            tls: {
                enabled: true as const,
                serverName: 'naive.example.com',
                certificatePath: '/var/lib/remnawave/singbox/naive-cert.pem',
                keyPath: '/var/lib/remnawave/singbox/naive-key.pem',
            },
            ...overrides,
        },
    };
}

describe('sing-box naive inbound generation', () => {
    it('defaults to port 56012 and refuses 443', () => {
        assert.equal(NAIVE_DEFAULT_LISTEN_PORT, 56012);
        assert.equal(validateNaiveListenPort(56012), null);
        assert.match(validateNaiveListenPort(443) ?? '', /reserved for Xray/);
        assert.match(validateNaiveListenPort(0) ?? '', /out of range/);
        const bad = buildSingboxConfig(
            sanitizeSingboxSyncRequest(naivePayload({ listenPort: 443 })),
        );
        assert.match(bad.error ?? '', /reserved for Xray/);
    });

    it('emits a naive inbound with username/password users and both networks', () => {
        const { config, error } = buildSingboxConfig(sanitizeSingboxSyncRequest(naivePayload()));
        assert.equal(error, null);
        const inbounds = config.inbounds as Record<string, unknown>[];
        assert.equal(inbounds.length, 1);
        const inbound = inbounds[0];
        assert.equal(inbound.type, 'naive');
        assert.equal(inbound.tag, 'naive-in');
        assert.equal(inbound.listen, '0.0.0.0');
        assert.equal(inbound.listen_port, 56012);
        assert.equal(inbound.network, undefined);
        assert.deepEqual(inbound.users, [{ username: 'alice', password: 'p@ss w0rd' }]);
        const tls = inbound.tls as Record<string, unknown>;
        assert.equal(tls.enabled, true);
        assert.equal(tls.server_name, 'naive.example.com');
        assert.equal(tls.certificate_path, '/var/lib/remnawave/singbox/naive-cert.pem');
        assert.equal((config.outbounds as { type: string }[])[0].type, 'direct');
    });

    it('passes tcp / udp and the QUIC congestion control through', () => {
        const tcp = buildSingboxConfig(
            sanitizeSingboxSyncRequest(naivePayload({ network: 'tcp' })),
        );
        assert.equal((tcp.config.inbounds as Record<string, unknown>[])[0].network, 'tcp');
        const udp = buildSingboxConfig(
            sanitizeSingboxSyncRequest(
                naivePayload({ network: 'udp', quicCongestionControl: 'cubic' }),
            ),
        );
        const inbound = (udp.config.inbounds as Record<string, unknown>[])[0];
        assert.equal(inbound.network, 'udp');
        assert.equal(inbound.quic_congestion_control, 'cubic');
        const junk = sanitizeSingboxSyncRequest(
            naivePayload({ network: 'quic', quicCongestionControl: 'nope' }),
        );
        assert.equal(junk.naive?.network, 'both');
        assert.equal(junk.naive?.quicCongestionControl, undefined);
    });

    it('rejects private and loopback destinations requested by naive clients', () => {
        const { config } = buildSingboxConfig(sanitizeSingboxSyncRequest(naivePayload()));
        const route = config.route as { rules: Record<string, unknown>[] };
        assert.deepEqual(route.rules[0], { inbound: ['naive-in'], action: 'resolve' });
        assert.deepEqual(route.rules[1], {
            inbound: ['naive-in'],
            ip_is_private: true,
            action: 'reject',
        });
    });

    it('coexists with AnyTLS in one config, and guards an AnyTLS-only config too', () => {
        const both = buildSingboxConfig(
            sanitizeSingboxSyncRequest({
                enabled: true,
                anytls: {
                    listen: '0.0.0.0',
                    listenPort: 56010,
                    users,
                    tls: { enabled: true, certificatePath: '/a.pem', keyPath: '/a.key' },
                },
                naive: naivePayload().naive,
            }),
        );
        assert.equal(both.error, null);
        assert.deepEqual(
            (both.config.inbounds as { type: string }[]).map((item) => item.type),
            ['anytls', 'naive'],
        );
        const only = buildSingboxConfig(
            sanitizeSingboxSyncRequest({
                enabled: true,
                anytls: {
                    listen: '0.0.0.0',
                    listenPort: 56010,
                    users,
                    tls: { enabled: true, certificatePath: '/a.pem', keyPath: '/a.key' },
                },
            }),
        );
        // AnyTLS gets the same private / loopback guard, scoped to its own tag.
        const onlyRoute = only.config.route as { rules: Record<string, unknown>[] };
        assert.deepEqual(onlyRoute.rules, [
            { inbound: ['anytls-in'], action: 'resolve' },
            { inbound: ['anytls-in'], ip_is_private: true, action: 'reject' },
        ]);
        const bothRoute = both.config.route as { rules: Record<string, unknown>[] };
        assert.deepEqual(bothRoute.rules[1], {
            inbound: ['anytls-in', 'naive-in'],
            ip_is_private: true,
            action: 'reject',
        });
    });

    it('needs users and a certificate', () => {
        const noUsers = buildSingboxConfig(sanitizeSingboxSyncRequest(naivePayload({ users: [] })));
        assert.match(noUsers.error ?? '', /at least one user/);
        const noCert = buildSingboxConfig(
            sanitizeSingboxSyncRequest(naivePayload({ tls: { enabled: true } })),
        );
        assert.match(noCert.error ?? '', /requires a TLS certificate/);
    });

    it('a payload without a naive key (older panel) means no naive inbound', () => {
        const parsed = sanitizeSingboxSyncRequest({ enabled: true, anytls: null });
        assert.equal(parsed.naive, null);
    });
});

describe('UDP port conflict', () => {
    it('fails clearly when the chosen UDP port is already taken', async () => {
        const socket = createSocket('udp4');
        await new Promise<void>((resolve, reject) => {
            socket.once('error', reject);
            socket.bind(0, '127.0.0.1', () => resolve());
        });
        const { port } = socket.address();
        try {
            await assert.rejects(checkUdpPortFree(port, '127.0.0.1'), {
                message: `UDP port ${port} is already in use`,
            });
        } finally {
            await new Promise<void>((resolve) => socket.close(() => resolve()));
        }
    });
});

// Real official sing-box: only when SINGBOX_BIN points at one and openssl exists.
const realBin = process.env.SINGBOX_BIN?.trim();
const hasOpenssl = spawnSync('openssl', ['version']).status === 0;

describe('official sing-box binary', { skip: !realBin || !hasOpenssl }, () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'naive-test-'));
    after(() => rmSync(dir, { recursive: true, force: true }));

    it('accepts the generated naive config and the generated self-signed certificate', async () => {
        const inbound = sanitizeSingboxSyncRequest(
            naivePayload({ tls: { enabled: true, serverName: 'naive.example.test' } }),
        ).naive!;
        const files = await materializeNaiveTls(inbound, dir);
        assert.ok(files.certificatePath.endsWith('naive-cert.pem'));
        const { config, error } = buildSingboxConfig(
            { enabled: true, anytls: null, naive: inbound },
            undefined,
            files,
        );
        assert.equal(error, null);
        const configPath = path.join(dir, 'config.json');
        writeFileSync(configPath, JSON.stringify(config));
        const result = spawnSync(realBin!, ['check', '-c', configPath], { encoding: 'utf8' });
        assert.equal(result.status, 0, `${result.stdout}${result.stderr}`);
    });

    it('supervisor starts naive, reports it, and fails clearly on a taken port', async () => {
        const free = await new Promise<number>((resolve, reject) => {
            const probe = createServer();
            probe.once('error', reject);
            probe.listen(0, '127.0.0.1', () => {
                const address = probe.address();
                probe.close(() =>
                    resolve(typeof address === 'object' && address ? address.port : 0),
                );
            });
        });
        process.env.SINGBOX_CONFIG_DIR = path.join(dir, 'sup');
        const supervisor = new SingboxSupervisorService();
        const request = sanitizeSingboxSyncRequest(
            naivePayload({
                listen: '127.0.0.1',
                listenPort: free,
                tls: { enabled: true, serverName: 'naive.example.test' },
            }),
        );
        try {
            const first = await supervisor.reconcile(request);
            assert.equal(first.error, null);
            const status = supervisor.status();
            assert.equal(status.running, true);
            assert.equal(status.inbounds.naive?.listenPort, free);
            assert.equal(status.inbounds.naive?.network, 'both');
            assert.equal(status.inbounds.naive?.users, 1);
            const pid = status.pid;
            await supervisor.reconcile(request);
            assert.equal(supervisor.status().pid, pid, 'same config keeps the process');

            // sing-box now holds the port: a second supervisor must refuse it.
            const second = new SingboxSupervisorService();
            const clash = await second.reconcile(request);
            assert.match(clash.error ?? '', /port \d+ is already in use/);
            assert.equal(second.status().running, false);

            await supervisor.reconcile({ enabled: false, anytls: null, naive: null });
            assert.equal(supervisor.status().running, false);
        } finally {
            await supervisor.onApplicationShutdown();
        }
    });
});
