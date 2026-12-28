import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { dirname, basename, join } from 'node:path';
import { digest, jsonWire, assertNoExternalReferences } from './plain-vless-recovery';
import { tlsAssetDigest } from './mixed-runtime-receipt';

const ROOT = '/var/lib/remnawave-management/tls-assets';
const MAX_BYTES = 1024 * 1024;
type AssetKind = 'certificate' | 'key';
type AssetRead = { bytes: Buffer; stamp: string };
type Reader = (path: string, kind: AssetKind) => Promise<AssetRead>;
function refuse(): never { throw new Error('MIXED_TLS_CUSTODY_REFUSED'); }
function record(v: unknown): Record<string, unknown> {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return refuse();
    return v as Record<string, unknown>;
}
function pemLines(b: Buffer): string[] {
    const s = b.toString('utf8');
    if (!b.length || b.length > MAX_BYTES || !Buffer.from(s).equals(b) ||
        !s.endsWith('\n') || /[\r\x00]/.test(s)) return refuse();
    return s.slice(0, -1).split('\n');
}
function sha(b: Buffer) { return createHash('sha256').update(b).digest('hex'); }
function stamp(s: Awaited<ReturnType<typeof lstat>>, extra = '') {
    return digest([s.dev, s.ino, s.mode, s.uid, s.gid, s.nlink, s.size, s.ctimeMs, s.mtimeMs, extra]);
}
function allowedPath(path: string, root: string): void {
    // Deliberately flat, root-provisioned snapshot directory. No generic
    // external path, symlink, traversal or live Let's Encrypt directory.
    if (dirname(path) !== root || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(basename(path)) ||
        path !== join(root, basename(path))) refuse();
}
async function trustedDirectories(root: string, owner: number): Promise<string> {
    const stamps: string[] = [];
    let p = root;
    for (;;) {
        const s = await lstat(p);
        if (!s.isDirectory() || s.isSymbolicLink() || s.uid !== owner || (s.mode & 0o022) !== 0 ||
            (p === root && (s.mode & 0o777) !== 0o700)) return refuse();
        stamps.push(stamp(s));
        if (p === '/') break;
        p = dirname(p);
    }
    return digest(stamps);
}
async function trustedRead(path: string, kind: AssetKind): Promise<AssetRead> {
    if (process.getuid?.() !== 0) return refuse();
    allowedPath(path, ROOT);
    const dirsBefore = await trustedDirectories(ROOT, 0);
    const f = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
        const before = await f.stat();
        if (!before.isFile() || before.uid !== 0 || before.nlink !== 1 || before.size < 1 ||
            before.size > MAX_BYTES || (before.mode & 0o022) !== 0 ||
            (kind === 'key' && (before.mode & 0o077) !== 0)) return refuse();
        const bytes = Buffer.alloc(before.size + 1);
        let count = 0;
        while (count < bytes.length) {
            const { bytesRead } = await f.read(bytes, count, bytes.length-count, count);
            if (!bytesRead) break;
            count += bytesRead;
        }
        const after = await f.stat(), current = await lstat(path);
        if (count !== before.size || stamp(before) !== stamp(after) ||
            stamp(after) !== stamp(current) || await trustedDirectories(ROOT, 0) !== dirsBefore) return refuse();
        return { bytes: bytes.subarray(0,count), stamp: stamp(after,dirsBefore) };
    } finally { await f.close(); }
}
export interface MixedAssetSnapshot {
    config: unknown;
    assetGeneration: string;
    tlsDigest: string;
}
/** Pure custody transform. The production API below supplies a fixed
 * root-owned, non-symlink reader. A caller never supplies its reader/root. */
async function capture(config: unknown, read: Reader): Promise<MixedAssetSnapshot> {
    const source = jsonWire(config), material = record(jsonWire(source));
    const witness: Array<{ path: string; kind: AssetKind; stamp: string; sha: string }> = [];
    if (!Array.isArray(material.inbounds) || !material.inbounds.length || material.inbounds.length > 128) return refuse();
    const tags: string[] = [];
    for (const raw of material.inbounds) {
        const i = record(raw);
        if (typeof i.tag !== 'string') return refuse();
        tags.push(i.tag);
        if (i.streamSettings === undefined) continue;
        const stream = record(i.streamSettings);
        if (stream.tlsSettings === undefined) continue;
        const tls = record(stream.tlsSettings);
        if (!Array.isArray(tls.certificates) || !tls.certificates.length || tls.certificates.length > 16) return refuse();
        for (const rawCert of tls.certificates) {
            const c = record(rawCert);
            const hasFile = Object.hasOwn(c,'certificateFile') || Object.hasOwn(c,'keyFile');
            if (!hasFile) continue;
            if (Object.hasOwn(c,'certificate') || Object.hasOwn(c,'key') ||
                typeof c.certificateFile !== 'string' || typeof c.keyFile !== 'string' ||
                c.certificateFile === c.keyFile) return refuse();
            for (const [field,kind] of [['certificateFile','certificate'],['keyFile','key']] as const) {
                const path = c[field] as string;
                allowedPath(path,ROOT);
                const a = await read(path,kind);
                const bytes = Buffer.from(a.bytes);
                if (!/^[a-f0-9]{64}$/.test(a.stamp)) return refuse();
                c[kind] = pemLines(bytes);
                witness.push({path,kind,stamp:a.stamp,sha:sha(bytes)});
                delete c[field];
            }
        }
    }
    assertNoExternalReferences(material);
    const tlsDigest = tlsAssetDigest(material,tags);
    // Re-read ALL bound references after the complete paired capture. The
    // caller must also rerun the production snapshot at receipt/CAS time.
    for (const w of witness) {
        const current = await read(w.path,w.kind);
        if (current.stamp !== w.stamp || sha(current.bytes) !== w.sha) return refuse();
    }
    return {config: material, tlsDigest, assetGeneration: digest({ source, witness, tlsDigest })};
}
export function captureMixedTLSAssets(config: unknown): Promise<MixedAssetSnapshot> {
    return capture(config,trustedRead);
}
export async function assertCurrentMixedTLSAssets(config: unknown, expected: MixedAssetSnapshot): Promise<void> {
    const current = await captureMixedTLSAssets(config);
    if (current.assetGeneration !== expected.assetGeneration || current.tlsDigest !== expected.tlsDigest ||
        digest(current.config) !== digest(expected.config)) return refuse();
}
