import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';

import { createVkCallsRoom, generateOlcrtcRoom, runOlcrtcGen, TFetch } from './olcrtc.rooms';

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

describe('generateOlcrtcRoom', () => {
    it('jitsi: random room on the requested instance, no binary needed', async () => {
        const result = await generateOlcrtcRoom(
            { provider: 'jitsi', jitsiInstance: 'meet.example.org' },
            { binary: '/nonexistent' },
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
