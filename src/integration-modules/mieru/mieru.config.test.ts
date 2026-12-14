import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, it } from 'node:test';

import { buildMitaServerConfig } from './mieru.config';
import { checkMieruPortFree } from './mieru.port';
import { ENV_MIERU_CONFIG_DIR, ENV_MITA_BIN, MieruSupervisorService } from './mieru.supervisor';
import {
    MIERU_DEFAULT_LISTEN_PORT,
    sanitizeMieruSyncRequest,
    validateMieruListenPort,
} from './mieru.types';

const users = [{ name: 'alice', password: 'p@ss word' }];

function payload(overrides: Record<string, unknown> = {}) {
    return {
        enabled: true,
        listen: '',
        listenPort: MIERU_DEFAULT_LISTEN_PORT,
        transport: 'TCP',
        users,
        ...overrides,
    };
}

function build(overrides: Record<string, unknown> = {}) {
    return buildMitaServerConfig(sanitizeMieruSyncRequest(payload(overrides)));
}

describe('mieru payload', () => {
    it('defaults to 56011/TCP and refuses 443', () => {
        const config = sanitizeMieruSyncRequest({ enabled: true, users });
        assert.equal(config.listenPort, 56011);
        assert.equal(config.transport, 'TCP');
        assert.match(validateMieruListenPort(443, 'TCP') ?? '', /reserved for Xray/);
        assert.match(validateMieruListenPort(443, 'UDP') ?? '', /reserved for Xray/);
        assert.match(validateMieruListenPort(70000, 'TCP') ?? '', /out of range/);
        assert.equal(validateMieruListenPort(56011, 'UDP'), null);
    });

    it('transport follows 3s-ui MieruTransport: UDP only when it says so', () => {
        assert.equal(sanitizeMieruSyncRequest(payload({ transport: 'udp' })).transport, 'UDP');
        assert.equal(sanitizeMieruSyncRequest(payload({ transport: 'quic' })).transport, 'TCP');
        assert.equal(sanitizeMieruSyncRequest(payload({ transport: undefined })).transport, 'TCP');
    });

    it('drops users mita would refuse and duplicates', () => {
        const config = sanitizeMieruSyncRequest(
            payload({
                users: [
                    ...users,
                    { name: 'alice', password: 'other' },
                    { name: '', password: 'x' },
                    { name: 'bob', password: '' },
                    { name: 'x'.repeat(65), password: 'x' },
                    { name: 'carol', password: 'y'.repeat(65) },
                    { name: 'dave', password: 'z' },
                ],
            }),
        );
        assert.deepEqual(config.users, [users[0], { name: 'dave', password: 'z' }]);
    });

    it('missing or malformed payload is disabled', () => {
        assert.equal(sanitizeMieruSyncRequest(undefined).enabled, false);
        assert.equal(sanitizeMieruSyncRequest([]).enabled, false);
        assert.equal(sanitizeMieruSyncRequest({ enabled: 'yes' }).enabled, false);
    });
});

describe('mita server config', () => {
    it('one port binding, users, direct egress', () => {
        const { config, error } = build();
        assert.equal(error, null);
        assert.deepEqual(config, {
            portBindings: [{ port: 56011, protocol: 'TCP' }],
            users: [{ name: 'alice', password: 'p@ss word' }],
            loggingLevel: 'INFO',
        });
        assert.equal('egress' in config, false);
        assert.doesNotMatch(JSON.stringify(config), /allowPrivateIP|allowLoopbackIP/);
    });

    it('UDP, listen address, MTU, user hint and traffic pattern', () => {
        const { config, error } = build({
            transport: 'UDP',
            listen: '203.0.113.7',
            mtu: 1400,
            userHintIsMandatory: true,
            trafficPattern: { seed: -7, unlockAll: true },
        });
        assert.equal(error, null);
        assert.deepEqual(config, {
            listenIPAddress: '203.0.113.7',
            portBindings: [{ port: 56011, protocol: 'UDP' }],
            users,
            loggingLevel: 'INFO',
            mtu: 1400,
            advancedSettings: { userHintIsMandatory: true },
            trafficPattern: { seed: -7, unlockAll: true },
        });
    });

    it('rejects 443, no users, bad MTU and bad listen address', () => {
        assert.match(build({ listenPort: 443 }).error ?? '', /reserved for Xray/);
        assert.match(build({ users: [] }).error ?? '', /no users/);
        assert.match(build({ mtu: 9000 }).error ?? '', /MTU/);
        assert.match(build({ listen: 'example.com' }).error ?? '', /not an IP/);
    });
});

describe('mieru port probe', () => {
    it('a taken TCP port fails clearly', async () => {
        const server = createServer();
        await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
        const port = (server.address() as { port: number }).port;
        try {
            await assert.rejects(checkMieruPortFree(port, '127.0.0.1', 'TCP'), {
                message: `TCP port ${port} is already in use`,
            });
        } finally {
            server.close();
        }
    });

    it('a taken UDP port fails clearly', async () => {
        const socket = createSocket('udp4');
        await new Promise<void>((resolve) => socket.bind(0, '127.0.0.1', () => resolve()));
        const port = socket.address().port;
        try {
            await assert.rejects(checkMieruPortFree(port, '127.0.0.1', 'UDP'), {
                message: `UDP port ${port} is already in use`,
            });
        } finally {
            socket.close();
        }
    });
});

// Runs the real official binary when MITA_BIN points at it, e.g.
// MITA_BIN=/tmp/mita/mita npm run test:mieru
const realMita = Boolean(process.env[ENV_MITA_BIN]) && process.platform === 'linux';

describe('official mita', { skip: !realMita }, () => {
    let dir = '';
    let supervisor: MieruSupervisorService | null = null;

    afterEach(async () => {
        await supervisor?.onApplicationShutdown();
        supervisor = null;
        if (dir) {
            rmSync(dir, { recursive: true, force: true });
        }
        delete process.env[ENV_MIERU_CONFIG_DIR];
    });

    function freshSupervisor(): MieruSupervisorService {
        dir = mkdtempSync(path.join(tmpdir(), 'mieru-'));
        process.env[ENV_MIERU_CONFIG_DIR] = dir;
        supervisor = new MieruSupervisorService();
        return supervisor;
    }

    async function freePort(): Promise<number> {
        const server = createServer();
        await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
        const port = (server.address() as { port: number }).port;
        await new Promise<void>((resolve) => server.close(() => resolve()));
        return port;
    }

    it('starts, reports RUNNING, restarts on change and stops', async () => {
        const mita = freshSupervisor();
        const port = await freePort();
        const config = payload({ listenPort: port, trafficPattern: { seed: 42 } });

        assert.equal((await mita.reconcile(sanitizeMieruSyncRequest(config))).error, null);
        const status = mita.status();
        assert.equal(status.running, true);
        assert.equal(status.version, '3.40.0');
        assert.equal(status.listenPort, port);

        assert.equal((await mita.reconcile(sanitizeMieruSyncRequest(config))).error, null);
        assert.equal(mita.status().pid, status.pid);

        const more = payload({
            listenPort: port,
            users: [...users, { name: 'bob', password: 'b' }],
        });
        assert.equal((await mita.reconcile(sanitizeMieruSyncRequest(more))).error, null);
        assert.notEqual(mita.status().pid, status.pid);
        assert.equal(mita.status().users, 2);

        await mita.reconcile(sanitizeMieruSyncRequest({ enabled: false }));
        assert.equal(mita.status().running, false);
    });

    it('fails the sync on a port someone else holds', async () => {
        const mita = freshSupervisor();
        const holder = createServer();
        await new Promise<void>((resolve) => holder.listen(0, '0.0.0.0', resolve));
        const port = (holder.address() as { port: number }).port;
        try {
            const result = await mita.reconcile(
                sanitizeMieruSyncRequest(payload({ listenPort: port })),
            );
            assert.equal(result.error, `TCP port ${port} is already in use`);
            assert.equal(mita.status().running, false);
        } finally {
            holder.close();
        }
    });
});
