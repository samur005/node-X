import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { buildSingboxConfig } from './singbox.config';
import {
    decodeQueryStatsResponse,
    encodeStatsForTests,
    singboxHasV2rayApi,
    singboxUserCounters,
} from './singbox.stats';
import { sanitizeSingboxSyncRequest } from './singbox.types';

const tls = {
    enabled: true as const,
    certificatePath: '/c.pem',
    keyPath: '/k.pem',
};

function bothPayload() {
    return sanitizeSingboxSyncRequest({
        enabled: true,
        anytls: {
            listen: '0.0.0.0',
            listenPort: 56010,
            users: [
                { name: 'alice', password: 'a1' },
                { name: 'bob', password: 'b1' },
            ],
            tls,
        },
        naive: {
            listen: '0.0.0.0',
            listenPort: 56012,
            network: 'both',
            users: [{ name: 'alice', password: 'n1' }],
            tls,
        },
    });
}

describe('sing-box per-user stats', () => {
    it('adds the V2Ray API with every anytls and naive user when asked', () => {
        const { config, error } = buildSingboxConfig(bothPayload(), undefined, undefined, {
            listen: '127.0.0.1:56113',
        });
        assert.equal(error, null);
        assert.deepEqual(config.experimental, {
            v2ray_api: {
                listen: '127.0.0.1:56113',
                stats: { enabled: true, users: ['alice', 'anytls:alice', 'anytls:bob'] },
            },
        });
        const inbounds = config.inbounds as Record<string, unknown>[];
        assert.deepEqual(inbounds[1].users, [{ username: 'alice', password: 'n1' }]);
    });

    it('leaves the API out without stats options', () => {
        const { config } = buildSingboxConfig(bothPayload());
        assert.equal(config.experimental, undefined);
    });

    it('detects the with_v2ray_api build tag from sing-box version', () => {
        const official =
            'sing-box version 1.14.7\n\nEnvironment: go1.26 linux/amd64\nTags: with_gvisor,with_quic,with_clash_api\nCGO: disabled\n';
        assert.equal(singboxHasV2rayApi(official), false);
        assert.equal(
            singboxHasV2rayApi(official.replace('with_clash_api', 'with_clash_api,with_v2ray_api')),
            true,
        );
        assert.equal(singboxHasV2rayApi(''), false);
    });

    it('round-trips QueryStatsResponse protobuf, including large values', () => {
        const stats = [
            { name: 'user>>>alice>>>traffic>>>uplink', value: 12345 },
            { name: 'user>>>anytls:bob>>>traffic>>>downlink', value: 2 ** 40 + 7 },
            { name: 'user>>>z>>>traffic>>>uplink', value: 0 },
        ];
        assert.deepEqual(decodeQueryStatsResponse(encodeStatsForTests(stats)), stats);
        assert.deepEqual(decodeQueryStatsResponse(new Uint8Array(0)), []);
    });

    it('groups counters per protocol and user', () => {
        const counters = singboxUserCounters([
            { name: 'user>>>anytls:alice>>>traffic>>>uplink', value: 10 },
            { name: 'user>>>anytls:alice>>>traffic>>>downlink', value: 20 },
            { name: 'user>>>alice>>>traffic>>>uplink', value: 1 },
            { name: 'user>>>alice>>>traffic>>>downlink', value: 2 },
            { name: 'user>>>bob>>>traffic>>>downlink', value: 5 },
            { name: 'inbound>>>naive-in>>>traffic>>>uplink', value: 99 },
            { name: 'user>>>a>b>>>traffic>>>uplink', value: 3 },
            { name: 'user>>>>>>traffic>>>uplink', value: 3 },
            { name: 'user>>>anytls:>>>traffic>>>uplink', value: 3 },
        ]);
        assert.deepEqual(counters, [
            { protocol: 'anytls', name: 'alice', upBytes: 10, downBytes: 20 },
            { protocol: 'naive', name: 'a>b', upBytes: 3, downBytes: 0 },
            { protocol: 'naive', name: 'alice', upBytes: 1, downBytes: 2 },
            { protocol: 'naive', name: 'bob', upBytes: 0, downBytes: 5 },
        ]);
    });
});
