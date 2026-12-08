import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
    existsSync,
    mkdirSync,
    mkdtempSync,
    rmSync,
    symlinkSync,
    utimesSync,
    writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, beforeEach, describe, it } from 'node:test';

import {
    certSearchRoots,
    clearAutoCertCache,
    discoverCertificate,
    ENV_SINGBOX_CERT_SEARCH_PATHS,
    matchDomain,
    normalizeDomain,
} from './singbox.autocert';
import { materializeAnytlsTls, materializeNaiveTls } from './singbox.certs';
import { sanitizeSingboxSyncRequest } from './singbox.types';

const hasOpenssl = spawnSync('openssl', ['version']).status === 0;
const root = mkdtempSync(path.join(tmpdir(), 'autocert-'));
const DAY = 24 * 60 * 60 * 1000;

after(() => rmSync(root, { recursive: true, force: true }));

/** Self-signed leaf with the given SANs, valid for `days` from now. */
function issue(
    dir: string,
    sans: string[],
    days: number,
    files = ['fullchain.pem', 'privkey.pem'],
) {
    mkdirSync(dir, { recursive: true });
    const [certName, keyName] = files as [string, string];
    const result = spawnSync('openssl', [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:P-256',
        '-nodes',
        '-days',
        String(days),
        '-keyout',
        path.join(dir, keyName),
        '-out',
        path.join(dir, certName),
        '-subj',
        `/CN=${sans[0]}`,
        '-addext',
        `subjectAltName=${sans.map((name) => `DNS:${name}`).join(',')}`,
    ]);
    assert.equal(result.status, 0, result.stderr?.toString());
}

describe('autocert name matching', () => {
    it('exact beats nothing, wildcard covers exactly one label', () => {
        assert.equal(matchDomain(['node.example.com'], 'node.example.com'), 'exact');
        assert.equal(matchDomain(['*.example.com'], 'node.example.com'), 'wildcard');
        assert.equal(matchDomain(['*.example.com'], 'a.node.example.com'), null);
        assert.equal(matchDomain(['*.example.com'], 'example.com'), null);
        assert.equal(matchDomain(['*.com'], 'example.com'), null);
        assert.equal(matchDomain(['other.example.com'], 'node.example.com'), null);
    });

    it('IP addresses and junk are not matchable names', () => {
        assert.equal(normalizeDomain('203.0.113.7'), '');
        assert.equal(normalizeDomain('2001:db8::1'), '');
        assert.equal(normalizeDomain('a/b'), '');
        assert.equal(normalizeDomain(' Node.Example.COM. '), 'node.example.com');
    });

    it('search roots: env first, then the defaults incl. letsencrypt and acme.sh', () => {
        const roots = certSearchRoots({ [ENV_SINGBOX_CERT_SEARCH_PATHS]: '/x:/y' });
        assert.deepEqual(roots.slice(0, 2), ['/x', '/y']);
        assert.ok(roots.includes('/etc/letsencrypt/live'));
        assert.ok(roots.includes('/root/.acme.sh'));
        assert.ok(roots.includes('/data/caddy/certificates'));
    });
});

describe('autocert discovery', { skip: !hasOpenssl }, () => {
    beforeEach(() => clearAutoCertCache());

    it('finds an exact certbot lineage and prefers it over a wildcard', async () => {
        const base = path.join(root, 'exact');
        issue(path.join(base, 'live/example.com'), ['*.example.com', 'example.com'], 300);
        issue(path.join(base, 'live/node.example.com'), ['node.example.com'], 60);
        const result = await discoverCertificate(['node.example.com'], {
            roots: [path.join(base, 'live')],
        });
        assert.equal(result.error, null);
        assert.equal(
            result.chosen?.certificatePath,
            path.join(base, 'live/node.example.com/fullchain.pem'),
        );
        assert.equal(result.chosen?.keyPath, path.join(base, 'live/node.example.com/privkey.pem'));
        assert.equal(result.chosen?.wildcard, false);
        assert.equal(result.chosen?.domain, 'node.example.com');
    });

    it('falls back to a wildcard (e.g. a -0001 lineage), acme.sh layout included', async () => {
        const base = path.join(root, 'wild');
        issue(path.join(base, 'acme/example.org_ecc'), ['example.org', '*.example.org'], 90, [
            'fullchain.cer',
            'example.org.key',
        ]);
        const result = await discoverCertificate(['', 'node.example.org'], {
            roots: [path.join(base, 'acme')],
        });
        assert.equal(result.error, null);
        assert.equal(result.chosen?.wildcard, true);
        assert.equal(
            result.chosen?.keyPath,
            path.join(base, 'acme/example.org_ecc/example.org.key'),
        );
    });

    it('skips expired and not-yet-valid certificates', async () => {
        const base = path.join(root, 'expired');
        issue(path.join(base, 'live/n.example.net'), ['n.example.net'], 10);
        const later = await discoverCertificate(['n.example.net'], {
            roots: [path.join(base, 'live')],
            now: new Date(Date.now() + 30 * DAY),
        });
        assert.equal(later.chosen, null);
        assert.match(later.error ?? '', /expired/);
        const earlier = await discoverCertificate(['n.example.net'], {
            roots: [path.join(base, 'live')],
            now: new Date(Date.now() - 30 * DAY),
        });
        assert.equal(earlier.chosen, null);
        assert.match(earlier.error ?? '', /not valid before/);
    });

    it('refuses a certificate whose key does not match', async () => {
        const base = path.join(root, 'mismatch');
        issue(path.join(base, 'a'), ['m.example.net'], 30);
        issue(path.join(base, 'b'), ['other.example.net'], 30);
        const dir = path.join(base, 'live/m.example.net');
        mkdirSync(dir, { recursive: true });
        symlinkSync(path.join(base, 'a/fullchain.pem'), path.join(dir, 'fullchain.pem'));
        symlinkSync(path.join(base, 'b/privkey.pem'), path.join(dir, 'privkey.pem'));
        const result = await discoverCertificate(['m.example.net'], {
            roots: [path.join(base, 'live')],
        });
        assert.equal(result.chosen, null);
        assert.match(result.error ?? '', /no matching private key/);
    });

    it('prefers the longest validity among equal matches and picks up renewals', async () => {
        const base = path.join(root, 'renew');
        issue(path.join(base, 'one'), ['r.example.net'], 20);
        issue(path.join(base, 'two'), ['r.example.net'], 80);
        const first = await discoverCertificate(['r.example.net'], { roots: [base] });
        assert.equal(first.chosen?.certificatePath, path.join(base, 'two/fullchain.pem'));

        // "Renewal" of one/: longer validity, new mtime -> re-read and chosen.
        issue(path.join(base, 'one'), ['r.example.net'], 200);
        const future = new Date(Date.now() + 5000);
        utimesSync(path.join(base, 'one/fullchain.pem'), future, future);
        utimesSync(path.join(base, 'one/privkey.pem'), future, future);
        const second = await discoverCertificate(['r.example.net'], { roots: [base] });
        assert.equal(second.chosen?.certificatePath, path.join(base, 'one/fullchain.pem'));
        assert.notEqual(second.chosen?.fingerprint, first.chosen?.fingerprint);
    });

    it('ignores CA files and reports a clear error when nothing matches', async () => {
        const base = path.join(root, 'none');
        mkdirSync(base, { recursive: true });
        writeFileSync(path.join(base, 'readme.txt'), 'x');
        const result = await discoverCertificate(['nothing.example.net'], { roots: [base] });
        assert.equal(result.chosen, null);
        assert.match(result.error ?? '', /no valid certificate .* nothing\.example\.net/);
        assert.match(result.error ?? '', /\/etc\/letsencrypt:\/etc\/letsencrypt:ro/);
        const ip = await discoverCertificate(['203.0.113.7'], { roots: [base] });
        assert.match(ip.error ?? '', /needs a host name/);
    });

    it('naive tls.auto uses the found files and never self-signs', async () => {
        const base = path.join(root, 'naive');
        issue(path.join(base, 'live/naive.example.com'), ['naive.example.com'], 30);
        process.env[ENV_SINGBOX_CERT_SEARCH_PATHS] = path.join(base, 'live');
        try {
            const config = sanitizeSingboxSyncRequest({
                enabled: true,
                anytls: null,
                naive: {
                    listen: '0.0.0.0',
                    listenPort: 56012,
                    network: 'both',
                    users: [{ name: 'a', password: 'b' }],
                    tls: { enabled: true, auto: true, autoDomains: ['naive.example.com'] },
                },
            });
            assert.equal(config.naive?.tls.auto, true);
            const files = await materializeNaiveTls(config.naive!, path.join(base, 'cfg'));
            assert.equal(
                files.certificatePath,
                path.join(base, 'live/naive.example.com/fullchain.pem'),
            );
            assert.equal(files.auto?.domain, 'naive.example.com');

            const missing = {
                ...config.naive!,
                tls: { enabled: true as const, auto: true, serverName: 'gone.example.com' },
            };
            await assert.rejects(
                materializeNaiveTls(missing, path.join(base, 'cfg')),
                /naive: no valid certificate/,
            );
        } finally {
            delete process.env[ENV_SINGBOX_CERT_SEARCH_PATHS];
        }
    });
});

describe('AnyTLS tls.auto', { skip: !hasOpenssl }, () => {
    const anytlsInbound = (tls: Record<string, unknown>) =>
        sanitizeSingboxSyncRequest({
            enabled: true,
            anytls: {
                listen: '0.0.0.0',
                listenPort: 56010,
                users: [{ name: 'a', password: 'b' }],
                tls: { enabled: true, ...tls },
            },
        }).anytls!;

    it('keeps tls.auto and autoDomains from the panel payload', () => {
        const inbound = anytlsInbound({
            auto: true,
            serverName: 'anytls.example.com',
            autoDomains: ['edge.example.com'],
        });
        assert.equal(inbound.tls.auto, true);
        assert.deepEqual(inbound.tls.autoDomains, ['edge.example.com']);
    });

    it('uses the certificate found for the SNI, then autoDomains, and never self-signs', async () => {
        const base = path.join(root, 'anytls');
        issue(path.join(base, 'live/edge.example.com'), ['edge.example.com'], 30);
        issue(path.join(base, 'live/anytls.example.com'), ['anytls.example.com'], 10);
        process.env[ENV_SINGBOX_CERT_SEARCH_PATHS] = path.join(base, 'live');
        try {
            const files = await materializeAnytlsTls(
                anytlsInbound({
                    auto: true,
                    serverName: 'anytls.example.com',
                    autoDomains: ['edge.example.com'],
                }),
                path.join(base, 'cfg'),
            );
            assert.equal(
                files.certificatePath,
                path.join(base, 'live/anytls.example.com/fullchain.pem'),
                'SNI beats the other names',
            );
            assert.equal(files.auto?.domain, 'anytls.example.com');

            const byDomain = await materializeAnytlsTls(
                anytlsInbound({ auto: true, autoDomains: ['edge.example.com'] }),
                path.join(base, 'cfg'),
            );
            assert.equal(
                byDomain.certificatePath,
                path.join(base, 'live/edge.example.com/fullchain.pem'),
            );
            assert.equal(
                existsSync(path.join(base, 'cfg', 'anytls-cert.pem')),
                false,
                'no self-signed certificate is generated',
            );
        } finally {
            delete process.env[ENV_SINGBOX_CERT_SEARCH_PATHS];
        }
    });

    it('fails with the searched locations when nothing matches (no self-signed fallback)', async () => {
        const base = path.join(root, 'anytls-missing');
        issue(path.join(base, 'live/other.example.com'), ['other.example.com'], 30);
        process.env[ENV_SINGBOX_CERT_SEARCH_PATHS] = path.join(base, 'live');
        try {
            await assert.rejects(
                materializeAnytlsTls(
                    anytlsInbound({ auto: true, serverName: 'gone.example.com' }),
                    path.join(base, 'cfg'),
                ),
                /AnyTLS: no valid certificate.*gone\.example\.com/,
            );
            assert.equal(existsSync(path.join(base, 'cfg', 'anytls-cert.pem')), false);
        } finally {
            delete process.env[ENV_SINGBOX_CERT_SEARCH_PATHS];
        }
    });
});

describe(
    'tls.auto fallback: the node picks its own certificate when no name matches',
    { skip: !hasOpenssl },
    () => {
        const inbound = (kind: 'anytls' | 'naive', tls: Record<string, unknown>) => {
            const config = sanitizeSingboxSyncRequest({
                enabled: true,
                anytls:
                    kind === 'anytls'
                        ? {
                              listen: '0.0.0.0',
                              listenPort: 56010,
                              users: [{ name: 'a', password: 'b' }],
                              tls: { enabled: true, ...tls },
                          }
                        : null,
                naive:
                    kind === 'naive'
                        ? {
                              listen: '0.0.0.0',
                              listenPort: 56012,
                              network: 'both',
                              users: [{ name: 'a', password: 'b' }],
                              tls: { enabled: true, ...tls },
                          }
                        : null,
            });
            return kind === 'anytls' ? config.anytls! : config.naive!;
        };
        const materialize = (kind: 'anytls' | 'naive', tls: Record<string, unknown>, dir: string) =>
            kind === 'anytls'
                ? materializeAnytlsTls(inbound('anytls', tls) as never, dir)
                : materializeNaiveTls(inbound('naive', tls) as never, dir);

        for (const kind of ['anytls', 'naive'] as const) {
            it(`${kind}: no names at all (node registered by IP) -> the valid cert with the latest expiry, selectedBy=fallback`, async () => {
                const base = path.join(root, `fallback-${kind}`);
                issue(path.join(base, 'live/short.example.test'), ['short.example.test'], 10);
                issue(path.join(base, 'live/long.example.test'), ['long.example.test'], 60);
                process.env[ENV_SINGBOX_CERT_SEARCH_PATHS] = path.join(base, 'live');
                try {
                    const files = await materialize(kind, { auto: true }, path.join(base, 'cfg'));
                    assert.equal(
                        files.certificatePath,
                        path.join(base, 'live/long.example.test/fullchain.pem'),
                    );
                    assert.equal(files.auto?.domain, 'long.example.test');
                    assert.equal(files.auto?.selectedBy, 'fallback');
                } finally {
                    delete process.env[ENV_SINGBOX_CERT_SEARCH_PATHS];
                }
            });

            it(`${kind}: only wildcard certificates -> no fallback (a wildcard has no concrete SNI)`, async () => {
                const base = path.join(root, `fallback-wild-${kind}`);
                issue(path.join(base, 'live/wild.example.test'), ['*.wild.example.test'], 60);
                process.env[ENV_SINGBOX_CERT_SEARCH_PATHS] = path.join(base, 'live');
                try {
                    await assert.rejects(
                        materialize(kind, { auto: true }, path.join(base, 'cfg')),
                        /no valid certificate with a matching private key found with a concrete/,
                    );
                } finally {
                    delete process.env[ENV_SINGBOX_CERT_SEARCH_PATHS];
                }
            });

            it(`${kind}: a manual SNI that matches nothing is not replaced by a fallback certificate`, async () => {
                const base = path.join(root, `fallback-sni-${kind}`);
                issue(path.join(base, 'live/other.example.test'), ['other.example.test'], 60);
                process.env[ENV_SINGBOX_CERT_SEARCH_PATHS] = path.join(base, 'live');
                try {
                    await assert.rejects(
                        materialize(
                            kind,
                            { auto: true, serverName: 'mine.example.test' },
                            path.join(base, 'cfg'),
                        ),
                        /no valid certificate.*mine\.example\.test/,
                    );
                } finally {
                    delete process.env[ENV_SINGBOX_CERT_SEARCH_PATHS];
                }
            });

            it(`${kind}: a name match wins over a longer-lived unrelated certificate`, async () => {
                const base = path.join(root, `fallback-match-${kind}`);
                issue(path.join(base, 'live/named.example.test'), ['named.example.test'], 10);
                issue(path.join(base, 'live/other.example.test'), ['other.example.test'], 90);
                process.env[ENV_SINGBOX_CERT_SEARCH_PATHS] = path.join(base, 'live');
                try {
                    const files = await materialize(
                        kind,
                        { auto: true, autoDomains: ['named.example.test'] },
                        path.join(base, 'cfg'),
                    );
                    assert.equal(files.auto?.domain, 'named.example.test');
                    assert.equal(files.auto?.selectedBy, 'autoDomains');
                    const bySni = await materialize(
                        kind,
                        { auto: true, serverName: 'other.example.test' },
                        path.join(base, 'cfg'),
                    );
                    assert.equal(bySni.auto?.selectedBy, 'sni');
                } finally {
                    delete process.env[ENV_SINGBOX_CERT_SEARCH_PATHS];
                }
            });
        }
    },
);
