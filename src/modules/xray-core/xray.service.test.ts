import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import type { StartXrayCommand } from '@libs/contracts/commands';

import type { INodeIntegration } from '@integration-modules/integrations.contract';
import { IntegrationsService } from '@integration-modules/integrations.service';

import { XrayService } from './xray.service';

const NAMES = ['singbox', 'mieru', 'qwdtt', 'awg', 'olcrtc'] as const;

type TBehaviour = 'ok' | 'error-result' | 'throw' | 'hang';

function fakeIntegration(name: string, behaviour: TBehaviour, calls: string[]): INodeIntegration {
    return {
        name,
        async sync() {
            calls.push(name);
            if (behaviour === 'throw') throw new Error(name + ' exploded');
            if (behaviour === 'hang') return new Promise(() => undefined);
            if (behaviour === 'error-result') return { error: name + ' has no certificate' };
            return { error: null };
        },
        async stop() {},
    };
}

const METADATA = {} as never;

function startBody(): StartXrayCommand.Request {
    return {
        internals: {
            metadata: METADATA,
            integrations: {},
            forceRestart: false,
            hashes: { emptyConfig: 'empty', inbounds: [] },
        },
        xrayConfig: { log: {}, inbounds: [], outbounds: [], routing: { rules: [] } },
    };
}

function makeXray(integrations: IntegrationsService, xrayStarts = true) {
    const events: string[] = [];
    const config = {
        getOrThrow: (key: string) => (key === 'DISABLE_HASHED_SET_CHECK' ? false : '/tmp/' + key),
    };
    const bus = { execute: async () => ({}) };
    const service = new XrayService(
        { stats: { getSysStats: async () => ({ isOk: true }) } } as never,
        {} as never,
        { prepare: async () => events.push('geodata') } as never,
        { prepare: async () => events.push('core') } as never,
        integrations,
        {
            extractUsersFromConfig: async () => events.push('users'),
            isNeedRestartCore: () => true,
        } as never,
        config as never,
        bus as never,
        bus as never,
    );
    const internals = service as unknown as Record<string, unknown>;
    internals.restartXrayProcess = async () => {
        events.push('xray-restart');
        return { error: null };
    };
    internals.getXrayInternalStatus = async () => ({
        isStarted: xrayStarts,
        error: xrayStarts ? null : 'boom',
    });
    internals.refreshXrayVersion = async () => undefined;
    internals.dumpTailBlock = async () => [];
    internals.xrayVersion = '26.0.0';
    return { service, events };
}

describe('Xray start is independent of sidecars', () => {
    for (const behaviour of ['throw', 'error-result', 'hang'] as const) {
        for (const failing of NAMES) {
            it('Xray starts when ' + failing + ' ' + behaviour, async () => {
                const calls: string[] = [];
                const integrations = new IntegrationsService(
                    NAMES.map((n) => fakeIntegration(n, n === failing ? behaviour : 'ok', calls)),
                );
                integrations.syncTimeoutMs = 25;
                const { service, events } = makeXray(integrations);

                const result = await service.startXray(startBody(), '127.0.0.1');

                assert.ok(result.isOk);
                const response = (
                    result as { response: { isStarted: boolean; error: string | null } }
                ).response;
                assert.equal(response.isStarted, true, 'Xray must be reported as started');
                assert.ok(events.includes('xray-restart'), 'Xray must be restarted');
                assert.deepEqual(calls, [...NAMES], 'every sidecar is still tried, in order');
                assert.ok(
                    response.error?.startsWith('sidecar sync failed: '),
                    String(response.error),
                );
                assert.ok(response.error?.includes('[' + failing + ']'), String(response.error));
                for (const other of NAMES.filter((n) => n !== failing)) {
                    assert.ok(!response.error?.includes('[' + other + ']'));
                }
            });
        }
    }

    it('reports every failing sidecar and still starts Xray', async () => {
        const calls: string[] = [];
        const integrations = new IntegrationsService(
            NAMES.map((n) =>
                fakeIntegration(n, n === 'singbox' || n === 'awg' ? 'throw' : 'ok', calls),
            ),
        );
        const { service, events } = makeXray(integrations);

        const response = (
            (await service.startXray(startBody(), '127.0.0.1')) as {
                response: { isStarted: boolean; error: string | null };
            }
        ).response;

        assert.equal(response.isStarted, true);
        assert.ok(events.includes('xray-restart'));
        assert.ok(response.error?.includes('[singbox] singbox exploded'));
        assert.ok(response.error?.includes('[awg] awg exploded'));
    });

    it('keeps the status clean when every sidecar is fine', async () => {
        const integrations = new IntegrationsService(
            NAMES.map((n) => fakeIntegration(n, 'ok', [])),
        );
        const { service } = makeXray(integrations);

        const response = (
            (await service.startXray(startBody(), '127.0.0.1')) as {
                response: { isStarted: boolean; error: string | null };
            }
        ).response;

        assert.deepEqual(
            { isStarted: response.isStarted, error: response.error },
            { isStarted: true, error: null },
        );
    });

    it('a service whose sync is not even guarded by IntegrationsService cannot block Xray', async () => {
        const broken = {
            sync: async () => {
                throw new Error('service level failure');
            },
        } as unknown as IntegrationsService;
        const { service, events } = makeXray(broken);

        const response = (
            (await service.startXray(startBody(), '127.0.0.1')) as {
                response: { isStarted: boolean; error: string | null };
            }
        ).response;

        assert.equal(response.isStarted, true);
        assert.ok(events.includes('xray-restart'));
        assert.equal(response.error, 'sidecar sync failed: service level failure');
    });

    it('still reports a real Xray failure and appends the sidecar error', async () => {
        const integrations = new IntegrationsService([fakeIntegration('singbox', 'throw', [])]);
        const { service } = makeXray(integrations, false);

        const response = (
            (await service.startXray(startBody(), '127.0.0.1')) as {
                response: { isStarted: boolean; error: string | null };
            }
        ).response;

        assert.equal(response.isStarted, false);
        assert.ok(response.error?.startsWith('boom'), String(response.error));
        assert.ok(response.error?.includes('[singbox] singbox exploded'));
    });

    it('missing node metadata is a status message, not a blocker', async () => {
        const integrations = new IntegrationsService([fakeIntegration('singbox', 'ok', [])]);
        const { service, events } = makeXray(integrations);
        const body = startBody();
        body.internals.metadata = undefined;

        const response = (
            (await service.startXray(body, '127.0.0.1')) as {
                response: { isStarted: boolean; error: string | null };
            }
        ).response;

        assert.equal(response.isStarted, true);
        assert.ok(events.includes('xray-restart'));
        assert.ok(response.error?.includes('Node metadata is missing'));
    });
});
