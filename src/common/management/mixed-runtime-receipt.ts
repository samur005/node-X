import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { digest, jsonWire, assertNoExternalReferences } from './plain-vless-recovery';
import { expectedMixedIdentity, type MixedInboundIdentity } from './mixed-inbound-identity';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const DECIMAL = /^[1-9][0-9]{0,20}$/;
function refuse(): never { throw new Error('MIXED_RUNTIME_V2_REFUSED'); }
function record(value: unknown): Record<string, unknown> {
    if (!value || typeof value !== 'object' || Array.isArray(value) ||
        ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return refuse();
    return value as Record<string, unknown>;
}
function exact(v: Record<string, unknown>, required: string[], optional: string[] = []) {
    if (required.some(k => !Object.hasOwn(v, k)) ||
        Object.keys(v).some(k => !required.includes(k) && !optional.includes(k))) refuse();
}
function matching(v: unknown, pattern: RegExp): string {
    if (typeof v !== 'string' || !pattern.test(v)) return refuse();
    return v;
}
function pem(v: unknown): string {
    if (!Array.isArray(v) || !v.length || v.length > 16384 ||
        v.some(s => typeof s !== 'string' || /[\r\n\x00]/.test(s))) return refuse();
    const text = v.join('\n') + '\n';
    if (Buffer.byteLength(text) > 1024 * 1024) return refuse();
    return text;
}
function checkedPair(c: Record<string, unknown>): string {
    // v2 deliberately supports only explicit, inline server keys. Unhandled
    // certificate selection/reloading options are refused, not guessed.
    exact(c, ['certificate', 'key'], ['usage', 'oneTimeLoading']);
    if ((c.usage !== undefined && c.usage !== 'encipherment') ||
        (c.oneTimeLoading !== undefined && c.oneTimeLoading !== true)) return refuse();
    const certs = pem(c.certificate), key = pem(c.key);
    const blocks = certs.match(/-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+?-----END CERTIFICATE-----\n/g);
    if (!blocks || blocks.join('') !== certs || blocks.length > 16 ||
        !/^-----BEGIN (PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY)-----\n[A-Za-z0-9+/=\n]+?-----END \1-----\n$/.test(key)) return refuse();
    try {
        const chain = blocks.map(block => new X509Certificate(block));
        const actual = createPublicKey(createPrivateKey(key)).export({ type: 'spki', format: 'der' });
        const leaf = chain[0].publicKey.export({ type: 'spki', format: 'der' });
        if (!actual.equals(leaf)) return refuse();
    } catch { return refuse(); }
    // Includes every line, chain order, key, and all allowed options.
    // The returned value is only a digest, never certificate/key material.
    return digest(c);
}
export function tlsAssetDigest(config: unknown, tags: readonly string[]): string {
    const cfg = record(config);
    assertNoExternalReferences(cfg);
    if (!Array.isArray(cfg.inbounds) || new Set(tags).size !== tags.length) return refuse();
    const found = new Set<string>();
    const assets: Array<{ tag: string; pairs: string[] }> = [];
    for (const raw of cfg.inbounds) {
        const inbound = record(raw);
        if (typeof inbound.tag !== 'string' || !tags.includes(inbound.tag)) continue;
        if (found.has(inbound.tag)) return refuse();
        found.add(inbound.tag);
        const stream = inbound.streamSettings === undefined ? {} : record(inbound.streamSettings);
        if (stream.security !== 'tls') {
            if (inbound.protocol === 'hysteria' || Object.hasOwn(stream, 'tlsSettings')) return refuse();
            continue;
        }
        const tls = record(stream.tlsSettings);
        if (!Array.isArray(tls.certificates) || !tls.certificates.length || tls.certificates.length > 16) return refuse();
        assets.push({ tag: inbound.tag, pairs: tls.certificates.map(c => checkedPair(record(c))) });
    }
    if (found.size !== tags.length || !assets.length) return refuse();
    assets.sort((a,b) => a.tag < b.tag ? -1 : a.tag > b.tag ? 1 : 0);
    return digest(assets);
}
export interface MixedRuntimeChallenge {
    version: 2; operationId: string; nonce: string; generation: string; nodeUuid: string;
    assetGeneration: string; tlsDigest: string; requestDigest: string;
}
export interface MixedRuntimeReceipt extends MixedRuntimeChallenge {
    effectiveConfigDigest: string; observedTlsDigest: string; usersDigest: string;
    coreVersion: '26.11.9'; nodeVersion: string; nodeIncarnation: string;
    pid: number; startTicks: string; servedReads: number;
}
function expectedBody(body: unknown, nodeUuid: string): { identities: MixedInboundIdentity[]; tlsDigest: string } {
    const b = record(body);
    exact(b, ['xrayConfig', 'internals']);
    const i = record(b.internals);
    exact(i, ['metadata', 'integrations', 'forceRestart', 'hashes']);
    if (i.forceRestart !== true || Object.keys(record(i.integrations)).length) return refuse();
    const m = record(i.metadata);
    exact(m, ['uuid', 'name', 'countryCode', 'id', 'tags']);
    if (m.uuid !== nodeUuid || typeof m.name !== 'string' || !m.name.length || m.name.length > 256 ||
        typeof m.countryCode !== 'string' || !/^[A-Z]{2}$/.test(m.countryCode) || !Number.isSafeInteger(m.id) || Number(m.id) < 1 ||
        !Array.isArray(m.tags) || m.tags.some(t => typeof t !== 'string')) return refuse();
    const identities = expectedMixedIdentity(b.xrayConfig, i.hashes);
    if (!identities.some(x => x.protocol === 'hysteria')) return refuse();
    return { identities, tlsDigest: tlsAssetDigest(b.xrayConfig, identities.map(x => x.tag)) };
}
export function mixedChallengeFor(body: unknown, operationId: string, nonce: string, generation: string,
    nodeUuid: string, assetGeneration: string): MixedRuntimeChallenge {
    matching(operationId, HEX32); matching(nonce, HEX64); matching(generation, DECIMAL);
    matching(nodeUuid, UUID); matching(assetGeneration, HEX64);
    const wire = jsonWire(body);
    const { tlsDigest } = expectedBody(wire, nodeUuid);
    const base = { version: 2 as const, operationId, nonce, generation, nodeUuid, assetGeneration, tlsDigest };
    return { ...base, requestDigest: digest({ ...base, body: wire }) };
}
const CHALLENGE_KEYS = ['version','operationId','nonce','generation','nodeUuid','assetGeneration','tlsDigest','requestDigest'];
export function validateMixedChallenge(body: unknown, challenge: unknown) {
    const c = record(challenge);
    exact(c, CHALLENGE_KEYS);
    if (c.version !== 2) return refuse();
    const actual = mixedChallengeFor(body, matching(c.operationId, HEX32), matching(c.nonce, HEX64),
        matching(c.generation, DECIMAL), matching(c.nodeUuid, UUID), matching(c.assetGeneration, HEX64));
    if (digest(c) !== digest(actual)) return refuse();
    return expectedBody(jsonWire(body), actual.nodeUuid);
}
export function checkMixedReceipt(body: unknown, challenge: MixedRuntimeChallenge, receipt: unknown,
    currentAssetGeneration: string): MixedRuntimeReceipt {
    const expected = validateMixedChallenge(body, challenge), r = record(receipt);
    exact(r, [...CHALLENGE_KEYS,'effectiveConfigDigest','observedTlsDigest','usersDigest',
        'coreVersion','nodeVersion','nodeIncarnation','pid','startTicks','servedReads']);
    const c = record(challenge);
    if (CHALLENGE_KEYS.some(k => r[k] !== c[k]) ||
        currentAssetGeneration !== challenge.assetGeneration ||
        r.observedTlsDigest !== expected.tlsDigest || r.usersDigest !== digest(expected.identities) ||
        r.coreVersion !== '26.11.9' || !Number.isSafeInteger(r.pid) || Number(r.pid) < 1 ||
        !Number.isSafeInteger(r.servedReads) || Number(r.servedReads) < 1 || Number(r.servedReads) > 16) return refuse();
    matching(r.effectiveConfigDigest, HEX64); matching(r.nodeIncarnation, HEX64);
    if (matching(r.nodeVersion, /^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?$/) === '0.0.0') return refuse();
    matching(r.startTicks, DECIMAL);
    return r as unknown as MixedRuntimeReceipt;
}
