import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { parseMitaMetrics } from './mieru.metrics';

const sample = `{
    "cipher - server": {
        "DirectDecrypt": 10,
        "FailedDirectDecrypt": 0
    },
    "users": {
        "alice": {
            "DownloadBytes": 2048,
            "UploadBytes": 512
        },
        "bob": {
            "UploadBytes": 7
        }
    },
    "traffic": {
        "InBytes": 9000
    }
}`;

describe('mita metrics', () => {
    it('reads per-user upload/download counters', () => {
        assert.deepEqual(parseMitaMetrics(sample), [
            { name: 'alice', upBytes: 512, downBytes: 2048 },
            { name: 'bob', upBytes: 7, downBytes: 0 },
        ]);
    });

    it('tolerates a log prefix around the JSON document', () => {
        assert.equal(parseMitaMetrics(`INFO ${sample}\n`)?.length, 2);
    });

    it('returns an empty list before any user connected', () => {
        assert.deepEqual(parseMitaMetrics('{"traffic": {"InBytes": 0}}'), []);
    });

    it('returns null for output that is not a metrics document', () => {
        assert.equal(parseMitaMetrics('mita server is not running'), null);
        assert.equal(parseMitaMetrics('{ broken'), null);
    });
});
