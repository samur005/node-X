import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { SidecarTrafficAccumulator } from './sidecar-traffic.accumulator';

describe('SidecarTrafficAccumulator', () => {
    it('reports the latest cumulative reading', () => {
        const acc = new SidecarTrafficAccumulator();
        acc.observe([{ key: 'a', upBytes: 10, downBytes: 20 }]);
        acc.observe([{ key: 'a', upBytes: 15, downBytes: 30 }]);
        assert.deepEqual(acc.totals(), [{ key: 'a', upBytes: 15, downBytes: 30 }]);
    });

    it('stays monotonic across a sidecar restart', () => {
        const acc = new SidecarTrafficAccumulator();
        acc.observe([
            { key: 'a', upBytes: 100, downBytes: 200 },
            { key: 'b', upBytes: 1, downBytes: 2 },
        ]);
        acc.newGeneration();
        assert.deepEqual(acc.totals(), [
            { key: 'a', upBytes: 100, downBytes: 200 },
            { key: 'b', upBytes: 1, downBytes: 2 },
        ]);
        acc.observe([{ key: 'a', upBytes: 5, downBytes: 7 }]);
        assert.deepEqual(acc.totals(), [
            { key: 'a', upBytes: 105, downBytes: 207 },
            { key: 'b', upBytes: 1, downBytes: 2 },
        ]);
    });

    it('drops a reading that started before the restart', () => {
        const acc = new SidecarTrafficAccumulator();
        const gen = acc.generation;
        acc.observe([{ key: 'a', upBytes: 50, downBytes: 50 }], gen);
        acc.newGeneration();
        assert.equal(acc.observe([{ key: 'a', upBytes: 60, downBytes: 60 }], gen), false);
        assert.deepEqual(acc.totals(), [{ key: 'a', upBytes: 50, downBytes: 50 }]);
    });

    it('keeps the old total when a counter goes backwards unexpectedly', () => {
        const acc = new SidecarTrafficAccumulator();
        acc.observe([{ key: 'a', upBytes: 40, downBytes: 40 }]);
        acc.observe([{ key: 'a', upBytes: 3, downBytes: 4 }]);
        assert.deepEqual(acc.totals(), [{ key: 'a', upBytes: 43, downBytes: 44 }]);
    });

    it('ignores negative and non-finite values', () => {
        const acc = new SidecarTrafficAccumulator();
        acc.observe([{ key: 'a', upBytes: -5, downBytes: Number.NaN }]);
        assert.deepEqual(acc.totals(), [{ key: 'a', upBytes: 0, downBytes: 0 }]);
    });
});
