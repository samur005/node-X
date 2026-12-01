import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';

import {
    createVkCallsRoom,
    generateOlcrtcRoom,
    pickJitsiInstance,
    probeJitsiInstance,
    runOlcrtcGen,
    TFetch,
} from './olcrtc.rooms';
import { DEFAULT_JITSI_POOL, OLCRTC_DEFAULT_JITSI_INSTANCE } from './olcrtc.types';

const dir = mkdtempSync(path.join(os.tmpdir(), 'olcrtc-rooms-test-'));
after(() => rmSync(dir, { recursive: true, force: true }));

/** A stand-in for the olcrtc binary: checks it got a gen config, then prints like upstream. */
function fakeBinary(name: string, body: string): string {
    const file = path.join(dir, name);
    writeFileSync(file, `#!/bin/sh\n${body}\n`);
    chmodSync(file, 0o755);
    return file;
}

const GEN_OK = fakeBinary(
    'gen-ok',
    [
        'grep -q "^mode: gen$" "$1" || exit 9',
        'grep -q "^  amount: 1$" "$1" || exit 9',
        'grep -q "provider: \\"salutejazz\\"" "$1" || exit 9',
        'echo "2026/12/01 02:52:26 olcrtc v0.15.1" >&2',
        'echo "4815162342:s3cr3tpw"',
    ].join('\n'),
);
const GEN_FAIL = fakeBinary(
    'gen-fail',
    [
        'echo "2026/12/01 02:52:26 olcrtc v0.15.1" >&2',
        'echo "2026/12/01 02:52:41 gen room 1: CreateRoom: anonymous rooms are disabled" >&2',
        'exit 1',
    ].join('\n'),
);
const GEN_HANG = fakeBinary('gen-hang', 'sleep 30');

function stubFetch(status: number, body: string, seen: { url?: string; body?: string }): TFetch {
    return async (url, init) => {
        seen.url = url;
        seen.body = init.body;
        return { ok: status >= 200 && status < 300, status, text: async () => body };
    };
}

describe('runOlcrtcGen', () => {
    it('reads the room id printed on stdout', async () => {
        const result = await runOlcrtcGen(GEN_OK, 'salutejazz', undefined, { tmpDir: dir });
        assert.deepEqual(result, { roomIds: ['4815162342:s3cr3tpw'], error: null });
    });

    it('reports the last stderr line without the timestamp on failure', async () => {
        const result = await runOlcrtcGen(GEN_FAIL, 'salutejazz', undefined, { tmpDir: dir });
        assert.deepEqual(result.roomIds, []);
        assert.equal(
            result.error,
            'olcrtc gen: gen room 1: CreateRoom: anonymous rooms are disabled',
        );
    });

    it('times out a hung generator', async () => {
        const result = await runOlcrtcGen(GEN_HANG, 'salutejazz', undefined, {
            tmpDir: dir,
            timeoutMs: 200,
        });
        assert.match(result.error ?? '', /timed out/);
    });

    it('reports a missing binary', async () => {
        const result = await runOlcrtcGen(path.join(dir, 'nope'), 'salutejazz', undefined, {
            tmpDir: dir,
        });
        assert.match(result.error ?? '', /ENOENT/);
    });
});

describe('createVkCallsRoom', () => {
    it('posts calls.start with the organizer token and canonicalizes join_link', async () => {
        const seen: { url?: string; body?: string } = {};
        const result = await createVkCallsRoom(
            'ORG_TOKEN',
            stubFetch(200, '{"response":{"join_link":"https://vk.com/call/join/AbCdEf/"}}', seen),
            'https://api.example.test',
        );
        assert.deepEqual(result, { roomId: 'https://vk.com/call/join/AbCdEf', error: null });
        assert.equal(seen.url, 'https://api.example.test/method/calls.start');
        assert.equal(seen.body, 'access_token=ORG_TOKEN&v=5.199');
    });

    it('surfaces VK API errors without echoing the token', async () => {
        const result = await createVkCallsRoom(
            'ORG_TOKEN',
            stubFetch(
                200,
                '{"error":{"error_code":5,"error_msg":"User authorization failed"}}',
                {},
            ),
        );
        assert.equal(result.roomId, null);
        assert.match(result.error ?? '', /error 5: User authorization failed/);
        assert.equal((result.error ?? '').includes('ORG_TOKEN'), false);
    });

    it('rejects a bad link, http errors and non-JSON', async () => {
        assert.match(
            (
                await createVkCallsRoom(
                    't',
                    stubFetch(200, '{"response":{"join_link":"https://evil/x"}}', {}),
                )
            ).error ?? '',
            /no valid join_link/,
        );
        assert.match(
            (await createVkCallsRoom('t', stubFetch(500, '', {}))).error ?? '',
            /http 500/,
        );
        assert.match(
            (await createVkCallsRoom('t', stubFetch(200, '<html>', {}))).error ?? '',
            /non-JSON/,
        );
    });
});

const JITSI_CONFIG_OK =
    "var config = { hosts: { domain: 'meet.jitsi' }, websocket: 'wss://x/xmpp-websocket' };";

/** Stub for https://<host>/config.js: ok | dead (502) | junk (200, no websocket) | hang. */
function jitsiFetch(
    hosts: Record<string, 'ok' | 'dead' | 'junk' | 'hang'>,
    probed: string[] = [],
): TFetch {
    return (url, init) => {
        const host = new URL(url).hostname;
        probed.push(host);
        const mode = hosts[host] ?? 'dead';
        if (mode === 'hang') {
            return new Promise((_, reject) =>
                init.signal?.addEventListener('abort', () => reject(new Error('aborted'))),
            );
        }
        const status = mode === 'dead' ? 502 : 200;
        const body = mode === 'ok' ? JITSI_CONFIG_OK : '<html>hello</html>';
        return Promise.resolve({ ok: status === 200, status, text: async () => body });
    };
}

describe('jitsi instance probing', () => {
    it('probe: needs 200 plus websocket and domain in config.js', async () => {
        const f = jitsiFetch({ 'a.example.org': 'ok', 'b.example.org': 'junk' });
        assert.equal(await probeJitsiInstance('a.example.org', f), true);
        assert.equal(await probeJitsiInstance('b.example.org', f), false);
        assert.equal(await probeJitsiInstance('c.example.org', f), false);
        const throwing: TFetch = async () => {
            throw new Error('ENOTFOUND');
        };
        assert.equal(await probeJitsiInstance('a.example.org', throwing), false);
    });

    it('picks the first pool host when it is healthy', async () => {
        const choice = await pickJitsiInstance(
            undefined,
            jitsiFetch({ 'meet.mamba.group': 'ok', 'meet.mirox.chat': 'ok' }),
        );
        assert.deepEqual(choice, { host: 'meet.mamba.group', source: 'pool' });
        assert.equal(DEFAULT_JITSI_POOL[0], 'meet.mamba.group');
    });

    it('skips dead and hanging hosts and picks the next healthy one in pool order', async () => {
        const started = Date.now();
        const choice = await pickJitsiInstance(
            undefined,
            jitsiFetch({
                'meet.mamba.group': 'hang',
                'meet.mirox.chat': 'dead',
                'conf.expressmoney.com': 'junk',
                'meet.riddlerx.org': 'ok',
                'm.catonmoon.com': 'ok',
            }),
            DEFAULT_JITSI_POOL,
            150,
        );
        assert.deepEqual(choice, { host: 'meet.riddlerx.org', source: 'pool' });
        assert.ok(Date.now() - started < 2_000, 'probes run in parallel with a timeout');
    });

    it('honors a healthy custom host without probing the pool', async () => {
        const probed: string[] = [];
        const choice = await pickJitsiInstance(
            'https://meet.example.org/',
            jitsiFetch({ 'meet.example.org': 'ok', 'meet.mamba.group': 'ok' }, probed),
        );
        assert.deepEqual(choice, { host: 'meet.example.org', source: 'requested' });
        assert.deepEqual(probed, ['meet.example.org']);
    });

    it('falls back to the pool when the custom host is down', async () => {
        const choice = await pickJitsiInstance(
            'meet.example.org',
            jitsiFetch({ 'meet.mirox.chat': 'ok' }),
        );
        assert.deepEqual(choice, { host: 'meet.mirox.chat', source: 'pool' });
    });

    it('treats meet.egovm.ru as not requested', async () => {
        const probed: string[] = [];
        const choice = await pickJitsiInstance(
            'meet.egovm.ru',
            jitsiFetch({ 'meet.egovm.ru': 'ok', 'meet.mamba.group': 'ok' }, probed),
        );
        assert.deepEqual(choice, { host: 'meet.mamba.group', source: 'pool' });
        assert.ok(!probed.includes('meet.egovm.ru'));
    });

    it('when every probe fails: keeps a custom host, else uses the default', async () => {
        const offline = jitsiFetch({});
        assert.deepEqual(await pickJitsiInstance('meet.example.org', offline), {
            host: 'meet.example.org',
            source: 'requested-unprobed',
        });
        assert.deepEqual(await pickJitsiInstance(undefined, offline), {
            host: OLCRTC_DEFAULT_JITSI_INSTANCE,
            source: 'fallback',
        });
        assert.equal(OLCRTC_DEFAULT_JITSI_INSTANCE, 'meet.mamba.group');
    });

    it('generateOlcrtcRoom builds the room on the chosen live host', async () => {
        const result = await generateOlcrtcRoom(
            { provider: 'jitsi' },
            { binary: '/nonexistent', fetch: jitsiFetch({ 'meet.mirox.chat': 'ok' }) },
        );
        assert.equal(result.error, null);
        assert.equal(result.jitsiInstance, 'meet.mirox.chat');
        assert.match(result.roomId ?? '', /^https:\/\/meet\.mirox\.chat\/rx[a-z0-9]{24}$/);
    });

    it('generateOlcrtcRoom never fails offline', async () => {
        const result = await generateOlcrtcRoom(
            { provider: 'jitsi', jitsiInstance: 'meet.egovm.ru' },
            { binary: '/nonexistent', fetch: jitsiFetch({}) },
        );
        assert.equal(result.error, null);
        assert.match(result.roomId ?? '', /^https:\/\/meet\.mamba\.group\/rx/);
    });
});

describe('generateOlcrtcRoom', () => {
    it('jitsi: random room on the requested instance, no binary needed', async () => {
        const result = await generateOlcrtcRoom(
            { provider: 'jitsi', jitsiInstance: 'meet.example.org' },
            { binary: '/nonexistent', fetch: jitsiFetch({ 'meet.example.org': 'ok' }) },
        );
        assert.equal(result.error, null);
        assert.match(result.roomId ?? '', /^https:\/\/meet\.example\.org\/rx[a-z0-9]{24}$/);
    });

    it('salutejazz: via mode: gen', async () => {
        const result = await generateOlcrtcRoom(
            { provider: 'salutejazz' },
            { binary: GEN_OK, tmpDir: dir },
        );
        assert.deepEqual(result, {
            provider: 'salutejazz',
            roomId: '4815162342:s3cr3tpw',
            error: null,
        });
    });

    it('salutejazz: passes the upstream error through', async () => {
        const result = await generateOlcrtcRoom(
            { provider: 'salutejazz' },
            { binary: GEN_FAIL, tmpDir: dir },
        );
        assert.equal(result.roomId, null);
        assert.match(result.error ?? '', /anonymous rooms are disabled/);
    });

    it('vkcalls: needs an organizer token, then calls calls.start', async () => {
        const missing = await generateOlcrtcRoom({ provider: 'vkcalls' }, { binary: GEN_OK });
        assert.match(missing.error ?? '', /organizerToken/);

        const ok = await generateOlcrtcRoom(
            { provider: 'vkcalls', organizerToken: 'T' },
            {
                binary: GEN_OK,
                fetch: stubFetch(
                    200,
                    '{"response":{"join_link":"https://vk.ru/call/join/xyz"}}',
                    {},
                ),
            },
        );
        assert.deepEqual(ok, {
            provider: 'vkcalls',
            roomId: 'https://vk.ru/call/join/xyz',
            error: null,
        });
    });

    it('refuses providers that cannot create rooms', async () => {
        for (const provider of ['telemost', 'mtslink', 'wbstream', 'max'] as const) {
            const result = await generateOlcrtcRoom({ provider }, { binary: GEN_OK });
            assert.equal(result.roomId, null);
            assert.match(result.error ?? '', /cannot auto-generate/);
        }
    });
});
