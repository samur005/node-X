import { deepEqual, equal, ok } from 'node:assert/strict';
import { test } from 'node:test';

import {
    averageCpuSpeedMHz,
    filesystemUsage,
    getNodeResources,
    parseMemoryResources,
    parseOsName,
} from './node-resources';

test('CPU MHz uses actual reported samples and never substitutes unavailable values', () => {
    equal(averageCpuSpeedMHz([{ speed: 0 }, { speed: 1000 }, { speed: 2001 }]), 1501);
    equal(averageCpuSpeedMHz([{ speed: 0 }, { speed: -1 }, { speed: Infinity }]), undefined);
    equal(averageCpuSpeedMHz([]), undefined);
});

test('memory and swap distinguish a genuine zero from missing counters', () => {
    deepEqual(
        parseMemoryResources(
            'MemTotal: 1024 kB\nMemFree: 1 kB\nMemAvailable: 512 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n',
        ),
        {
            ram: { total: 1048576, used: 524288 },
            swap: { total: 0, used: 0 },
        },
    );
    deepEqual(parseMemoryResources('MemTotal: 1 kB\nMemAvailable: 2 kB\nSwapTotal: 33 kB\n'), {
        ram: undefined,
        swap: undefined,
    });
});

test('filesystem usage uses free blocks and rejects inconsistent values', () => {
    deepEqual(filesystemUsage({ bsize: 4096, blocks: 100, bfree: 70 }), {
        used: 122880,
        total: 409600,
    });
    equal(filesystemUsage({ bsize: 4096, blocks: 100, bfree: 101 }), undefined);
});

test('OS display label reads only PRETTY_NAME', () => {
    equal(parseOsName('NAME=Ubuntu\nPRETTY_NAME="Ubuntu 26.04"\n'), 'Ubuntu 26.04');
    equal(parseOsName('NAME=Ubuntu\n'), undefined);
});

test('concurrent callers share one live sample', async () => {
    const first = getNodeResources();
    equal(getNodeResources(), first);
    const result = await first;
    ok((result?.disk?.total ?? 0) > 0);
});
