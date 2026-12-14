import type { AddressInfo } from 'node:net';

import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';

import { OlcrtcSupervisorService } from './olcrtc.supervisor';
import { olcrtcKeyId } from './olcrtc.types';

const KEY_A = 'a'.repeat(64);
const KEY_B = 'b'.repeat(64);

const dir = mkdtempSync(path.join(os.tmpdir(), 'olcrtc-sup-test-'));
const hupLog = path.join(dir, 'hup.log');
const startLog = path.join(dir, 'start.log');
const bin = path.join(dir, 'olcrtc');
writeFileSync(
    bin,
    [
        '#!/bin/sh',
        'if [ "$1" = "-version" ]; then echo "olcrtc v0.15.1"; exit 0; fi',
        `echo start >> "${startLog}"`,
        `trap 'echo hup >> "${hupLog}"' HUP`,
        "trap 'exit 0' TERM",
        'while :; do sleep 0.05; done',
        '',
    ].join('\n'),
);
chmodSync(bin, 0o755);

let statsServer: http.Server;
let statsPort = 0;
const statsBody = {
    link: 'up',
    keys: { [olcrtcKeyId(KEY_A)]: { up: 11, down: 22 } },
    total: { up: 11, down: 22 },
};

const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const lines = (file: string) =>
    existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).length : 0;

before(async () => {
    process.env.OLCRTC_BIN = bin;
    statsServer = http.createServer((req, res) => {
        if (req.url !== '/stats') {
            res.statusCode = 404;
            res.end();
            return;
        }
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(statsBody));
    });
    await new Promise<void>((resolve) => statsServer.listen(0, '127.0.0.1', resolve));
    statsPort = (statsServer.address() as AddressInfo).port;
});

after(() => {
    statsServer.close();
    delete process.env.OLCRTC_BIN;
    rmSync(dir, { recursive: true, force: true });
});

// Jitsi room generation probes https://<host>/config.js: answer for the test host
// only, so the suite never touches the network.
const realFetch = globalThis.fetch;
globalThis.fetch = (async (input: string | URL | Request) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    if (url.hostname === 'meet.example.org' && url.pathname === '/config.js') {
        return new Response("var config = { hosts: { domain: 'x' }, websocket: 'wss://x' };", {
            status: 200,
        });
    }
    return new Response('nope', { status: 502 });
}) as typeof fetch;
after(() => {
    globalThis.fetch = realFetch;
});

describe('OlcrtcSupervisorService (fake binary)', { skip: process.platform !== 'linux' }, () => {
    const supervisor = new OlcrtcSupervisorService();
    const configDir = path.join(dir, 'state');
    const base = () => ({
        enabled: true,
        configDir,
        instance: {
            provider: 'jitsi' as const,
            autoGenerateRoom: true,
            jitsiInstance: 'meet.example.org',
            statsPort,
        },
        keys: [{ id: 'user-a', key: KEY_A }],
    });

    after(async () => {
        await supervisor.onApplicationShutdown();
    });

    let firstRoom = '';

    it('auto-generates a room, writes YAML + keys and starts', async () => {
        const result = await supervisor.reconcile(base());
        assert.equal(result.error, null);
        assert.equal(result.running, true);
        assert.equal(result.roomGenerated, true);
        assert.match(result.roomId ?? '', /^https:\/\/meet\.example\.org\/rx/);
        firstRoom = result.roomId ?? '';

        const yaml = readFileSync(path.join(configDir, 'server.yaml'), 'utf8');
        assert.match(yaml, /^mode: srv$/m);
        assert.match(yaml, new RegExp(`listen: "127.0.0.1:${statsPort}"`));
        assert.equal(yaml.includes(KEY_A), false);
        assert.equal(readFileSync(path.join(configDir, 'keys.txt'), 'utf8'), `${KEY_A}\n`);
        await wait(150);
        assert.equal(lines(startLog), 1);
    });

    it('reuses the cached room on the next sync and SIGHUPs on a key change only', async () => {
        const result = await supervisor.reconcile({
            ...base(),
            keys: [
                { id: 'user-a', key: KEY_A },
                { id: 'user-b', key: KEY_B },
            ],
        });
        assert.equal(result.error, null);
        assert.equal(result.roomId, firstRoom);
        assert.equal(result.keys, 2);
        await wait(200);
        assert.equal(lines(startLog), 1, 'no restart for a key-only change');
        assert.equal(lines(hupLog), 1, 'one SIGHUP');
    });

    it('does nothing when the payload is unchanged', async () => {
        await supervisor.reconcile({
            ...base(),
            keys: [
                { id: 'user-a', key: KEY_A },
                { id: 'user-b', key: KEY_B },
            ],
        });
        await wait(150);
        assert.equal(lines(startLog), 1);
        assert.equal(lines(hupLog), 1);
    });

    it('reports per-key traffic and status from GET /stats', async () => {
        assert.deepEqual(await supervisor.traffic(), [
            { id: 'user-a', keyId: olcrtcKeyId(KEY_A), rxBytes: 11, txBytes: 22 },
            { id: 'user-b', keyId: olcrtcKeyId(KEY_B), rxBytes: 0, txBytes: 0 },
        ]);
        const status = await supervisor.status();
        assert.equal(status.running, true);
        assert.ok(status.pid > 0);
        assert.equal(status.link, 'up');
        assert.equal(status.keys, 2);
        assert.equal(status.provider, 'jitsi');
        assert.equal(status.transport, 'datachannel');
        assert.equal(status.roomId, firstRoom);
        assert.equal(status.version, 'v0.15.1');
    });

    it('restarts when the room changes', async () => {
        const result = await supervisor.reconcile({
            ...base(),
            instance: { ...base().instance, roomId: 'https://meet.example.org/fixedroom' },
        });
        assert.equal(result.error, null);
        assert.equal(result.roomGenerated, false);
        await wait(200);
        assert.equal(lines(startLog), 2);
    });

    it('rejects an unsupported provider/transport pair without touching the process', async () => {
        const result = await supervisor.reconcile({
            ...base(),
            instance: {
                ...base().instance,
                provider: 'vkcalls' as const,
                transport: 'datachannel' as const,
            },
        });
        assert.match(result.error ?? '', /not supported/);
        assert.match((await supervisor.status()).error ?? '', /not supported/);
    });

    it('stops with no keys and when disabled', async () => {
        const noKeys = await supervisor.reconcile({ ...base(), keys: [] });
        assert.equal(noKeys.error, null);
        assert.equal(noKeys.running, false);

        await supervisor.reconcile(base());
        assert.equal(supervisor.isRunning(), true);

        const off = await supervisor.reconcile({
            enabled: false,
            instance: null,
            keys: [],
            configDir,
        });
        assert.equal(off.error, null);
        assert.equal(off.running, false);
        assert.deepEqual(await supervisor.traffic(), []);
    });
});
