/**
 * Node-side TLS certificate auto-discovery for the naive inbound
 * (tls.auto). Combined Remnawave X work is AGPL-3.0-only.
 *
 * Looks for an existing certificate + private key on the node (certbot,
 * acme.sh, Caddy storage, nginx ssl dirs of the remnawave-reverse-proxy
 * installer, or a custom dir), picks the one that covers the wanted host
 * name and returns its paths. Never generates anything: when nothing usable
 * is found the caller gets an error that lists what was searched.
 *
 * Matching: an exact DNS SAN beats a wildcard (*.parent covers exactly one
 * extra label, RFC 6125); expired or not-yet-valid certificates and keys
 * that do not belong to the certificate are skipped; among the rest the
 * longest remaining validity wins. Files are re-read only when their mtime
 * or size changed, so renewals are picked up on the next check.
 */

import { createHash, createPublicKey, X509Certificate } from 'node:crypto';
import { readdir, readFile, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';

/** Extra search roots, ':'-separated, searched before the defaults. */
export const ENV_SINGBOX_CERT_SEARCH_PATHS = 'SINGBOX_CERT_SEARCH_PATHS';

/**
 * Default roots. node-X runs in Docker: a root is only useful when it is
 * mounted into the container (read-only is enough), e.g.
 * `- /etc/letsencrypt:/etc/letsencrypt:ro`.
 */
export function defaultCertSearchRoots(): string[] {
    const home = os.homedir();
    const roots = [
        // certbot (also what remnawave-reverse-proxy installs use); live/ holds
        // symlinks into archive/, so the whole /etc/letsencrypt must be mounted.
        '/etc/letsencrypt/live',
        // acme.sh default homes (<domain>/ and <domain>_ecc/ lineages)
        '/root/.acme.sh',
        path.join(home, '.acme.sh'),
        '/acme.sh',
        // Caddy storage: host install, root, and the official image's /data
        '/var/lib/caddy/.local/share/caddy/certificates',
        '/root/.local/share/caddy/certificates',
        '/data/caddy/certificates',
        // remnawave-reverse-proxy Caddy installs: caddy_data mounted read-only
        '/var/lib/remnawave/caddy-data/caddy/certificates',
        // nginx-style ssl dirs (the installer's nginx sees letsencrypt here)
        '/etc/nginx/ssl',
        // anything the operator drops in by hand; the installer's ./ssl copies
        '/etc/remnawave/certs',
        '/var/lib/remnawave/certs',
    ];
    return [...new Set(roots)];
}

export function certSearchRoots(env: NodeJS.ProcessEnv = process.env): string[] {
    const extra = (env[ENV_SINGBOX_CERT_SEARCH_PATHS] ?? '')
        .split(':')
        .map((item) => item.trim())
        .filter(Boolean);
    return [...new Set([...extra, ...defaultCertSearchRoots()])];
}

/**
 * How the certificate was chosen: 'sni' = it covers the listener SNI,
 * 'autoDomains' = it covers one of the node's public host names, 'fallback' =
 * nothing matched a name and this is the valid certificate with the latest
 * expiry (only when fallback is allowed and no SNI was set).
 */
export type TAutoCertSelectedBy = 'sni' | 'autoDomains' | 'fallback';

export interface IAutoCertCandidate {
    certificatePath: string;
    keyPath: string;
    /** Host name this certificate serves: the matched wanted name, or (fallback) its first concrete DNS name. */
    domain: string;
    wildcard: boolean;
    selectedBy: TAutoCertSelectedBy;
    notBefore: string;
    notAfter: string;
    subject: string;
    issuer: string;
    /** SHA-256 of the certificate file plus the key file's mtime; changes on renewal. */
    fingerprint: string;
}

export interface IAutoCertResult {
    chosen: IAutoCertCandidate | null;
    /** Why nothing was chosen (or why other candidates were skipped). */
    error: string | null;
    searched: string[];
}

interface IParsedCertFile {
    mtimeMs: number;
    size: number;
    sha256: string;
    leaf: X509Certificate | null;
    certCount: number;
}

interface IParsedKeyFile {
    mtimeMs: number;
    size: number;
    spki: string | null;
}

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_DEPTH = 4;
const MAX_FILES = 4000;
const CERT_EXT = /\.(pem|crt|cer|cert)$/i;
const KEY_EXT = /\.(pem|key)$/i;

const certCache = new Map<string, IParsedCertFile>();
const keyCache = new Map<string, IParsedKeyFile>();

/** Test hook. */
export function clearAutoCertCache(): void {
    certCache.clear();
    keyCache.clear();
}

/** Lower-case, no trailing dot; '' for IP literals or junk (certs for IPs are not matched by name). */
export function normalizeDomain(value: string): string {
    const host = value.trim().toLowerCase().replace(/\.$/, '');
    if (!host || host.includes(':') || /^\d+(\.\d+){3}$/.test(host)) {
        return '';
    }
    if (!/^[a-z0-9*]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(host)) {
        return '';
    }
    return host;
}

export function dnsNames(cert: X509Certificate): string[] {
    const san = cert.subjectAltName ?? '';
    const names: string[] = [];
    for (const part of san.split(',')) {
        const item = part.trim();
        if (item.startsWith('DNS:')) {
            names.push(item.slice(4).toLowerCase().replace(/\.$/, ''));
        }
    }
    return names;
}

/** 'exact' | 'wildcard' | null for one wanted name against a certificate's DNS SANs. */
export function matchDomain(names: string[], domain: string): 'exact' | 'wildcard' | null {
    if (!domain) {
        return null;
    }
    if (names.includes(domain)) {
        return 'exact';
    }
    const dot = domain.indexOf('.');
    if (dot <= 0) {
        return null;
    }
    const parent = domain.slice(dot + 1);
    // A wildcard needs at least two labels after it (no "*.com").
    if (parent.includes('.') && names.includes(`*.${parent}`)) {
        return 'wildcard';
    }
    return null;
}

/**
 * Concrete (non-wildcard) host names of a certificate, for the fallback pick:
 * DNS SANs first, the subject CN only when there is no DNS SAN. A wildcard has
 * no concrete host, so it never yields a name.
 */
export function concreteNames(cert: X509Certificate): string[] {
    const names = dnsNames(cert)
        .map(normalizeDomain)
        .filter((name) => name && !name.includes('*'));
    if (dnsNames(cert).length > 0) {
        return [...new Set(names)];
    }
    const cn =
        cert.subject
            .split('\n')
            .find((line) => line.startsWith('CN='))
            ?.slice(3) ?? '';
    const name = normalizeDomain(cn);
    return name && !name.includes('*') && name.includes('.') ? [name] : [];
}

export async function discoverCertificate(
    wanted: string[],
    options: {
        roots?: string[];
        now?: Date;
        /** The listener SNI (first wanted name), to tell 'sni' from 'autoDomains'. */
        primary?: string;
        /**
         * When no wanted name matches, pick the valid certificate with the latest
         * expiry that has a concrete (non-wildcard) name. Used for AnyTLS so
         * the node can choose its own SNI; callers pass it only without a manual SNI.
         */
        fallback?: boolean;
    } = {},
): Promise<IAutoCertResult> {
    const domains = [...new Set(wanted.map(normalizeDomain).filter(Boolean))];
    const primary = normalizeDomain(options.primary ?? '');
    const roots = options.roots ?? certSearchRoots();
    const now = options.now ?? new Date();
    if (domains.length === 0 && !options.fallback) {
        return {
            chosen: null,
            error: 'automatic certificate search needs a host name (SNI or a domain host address); an IP address cannot be matched',
            searched: roots,
        };
    }

    const dirs = new Map<string, string[]>();
    let budget = MAX_FILES;
    for (const root of roots) {
        budget = await collect(root, 0, dirs, budget);
        if (budget <= 0) {
            break;
        }
    }

    const candidates: (IAutoCertCandidate & { rank: number[] })[] = [];
    const skipped: string[] = [];
    for (const [dir, files] of dirs) {
        const certs: { file: string; parsed: IParsedCertFile }[] = [];
        const keys: { file: string; parsed: IParsedKeyFile }[] = [];
        for (const file of files) {
            const full = path.join(dir, file);
            if (CERT_EXT.test(file)) {
                const parsed = await readCert(full);
                if (parsed?.leaf) {
                    certs.push({ file: full, parsed });
                    continue;
                }
            }
            if (KEY_EXT.test(file)) {
                const parsed = await readKey(full);
                if (parsed?.spki) {
                    keys.push({ file: full, parsed });
                }
            }
        }
        for (const cert of certs) {
            const leaf = cert.parsed.leaf as X509Certificate;
            const names = dnsNames(leaf);
            let best: { domain: string; kind: 'exact' | 'wildcard'; index: number } | null = null;
            domains.forEach((domain, index) => {
                const kind = matchDomain(names, domain);
                if (!kind) {
                    return;
                }
                if (
                    !best ||
                    (kind === 'exact' && best.kind === 'wildcard') ||
                    (kind === best.kind && index < best.index)
                ) {
                    best = { domain, kind, index };
                }
            });
            let match: { domain: string; kind: 'exact' | 'wildcard' | 'fallback'; index: number };
            if (best) {
                match = best as { domain: string; kind: 'exact' | 'wildcard'; index: number };
            } else if (options.fallback) {
                const concrete = concreteNames(leaf)[0];
                if (!concrete) {
                    if (dnsNames(leaf).some((name) => name.startsWith('*.'))) {
                        skipped.push(
                            `${cert.file}: wildcard certificate has no concrete host name for SNI`,
                        );
                    }
                    continue;
                }
                match = { domain: concrete, kind: 'fallback', index: 0 };
            } else {
                continue;
            }
            const notBefore = new Date(leaf.validFrom);
            const notAfter = new Date(leaf.validTo);
            if (!(notAfter.getTime() > now.getTime())) {
                skipped.push(`${cert.file} (${match.domain}): expired ${notAfter.toISOString()}`);
                continue;
            }
            if (notBefore.getTime() > now.getTime()) {
                skipped.push(
                    `${cert.file} (${match.domain}): not valid before ${notBefore.toISOString()}`,
                );
                continue;
            }
            const leafSpki = spkiOf(leaf);
            const key = keys.find((item) => item.parsed.spki === leafSpki);
            if (!key) {
                skipped.push(`${cert.file} (${match.domain}): no matching private key next to it`);
                continue;
            }
            candidates.push({
                certificatePath: cert.file,
                keyPath: key.file,
                domain: match.domain,
                wildcard: match.kind === 'wildcard',
                selectedBy:
                    match.kind === 'fallback'
                        ? 'fallback'
                        : primary && match.domain === primary
                          ? 'sni'
                          : 'autoDomains',
                notBefore: notBefore.toISOString(),
                notAfter: notAfter.toISOString(),
                subject: leaf.subject.replace(/\n/g, ', '),
                issuer: leaf.issuer.replace(/\n/g, ', '),
                fingerprint: `${cert.parsed.sha256}:${key.parsed.mtimeMs}:${key.parsed.size}`,
                // exact first, then the earlier wanted name, then the longest
                // validity, then a full chain over a bare leaf, then the path.
                rank: [
                    match.kind === 'exact' ? 0 : match.kind === 'wildcard' ? 1 : 2,
                    match.index,
                    -notAfter.getTime(),
                    cert.parsed.certCount > 1 ? 0 : 1,
                ],
            });
        }
    }

    candidates.sort((a, b) => {
        for (let i = 0; i < a.rank.length; i += 1) {
            const diff = (a.rank[i] ?? 0) - (b.rank[i] ?? 0);
            if (diff !== 0) {
                return diff;
            }
        }
        return a.certificatePath.localeCompare(b.certificatePath);
    });

    const first = candidates[0];
    if (first) {
        const { rank: _rank, ...chosen } = first;
        return { chosen, error: null, searched: roots };
    }
    const reasons = skipped.length > 0 ? `; skipped: ${skipped.slice(0, 5).join('; ')}` : '';
    const forNames =
        domains.length > 0
            ? `for ${domains.join(', ')}`
            : 'with a concrete (non-wildcard) host name';
    return {
        chosen: null,
        error:
            `no valid certificate with a matching private key found ${forNames} ` +
            `in ${roots.join(', ')}${reasons}. Mount the certificate directory into the node ` +
            `container (e.g. /etc/letsencrypt:/etc/letsencrypt:ro) or choose PEM / node files`,
        searched: roots,
    };
}

async function collect(
    dir: string,
    depth: number,
    out: Map<string, string[]>,
    budget: number,
): Promise<number> {
    if (budget <= 0 || depth > MAX_DEPTH) {
        return budget;
    }
    let entries: string[];
    try {
        entries = await readdir(dir);
    } catch {
        return budget;
    }
    const files: string[] = [];
    for (const name of entries.sort()) {
        if (budget <= 0) {
            break;
        }
        // certbot keeps old copies in archive/ (reached through live/ symlinks)
        // and keys/ / csr/ hold unrelated material; acme.sh backups too.
        if (name.startsWith('.') && depth > 0) {
            continue;
        }
        const full = path.join(dir, name);
        let info;
        try {
            info = await stat(full);
        } catch {
            continue;
        }
        if (info.isDirectory()) {
            if (['archive', 'csr', 'keys', 'backup', 'deploy', 'dnsapi', 'notify'].includes(name)) {
                continue;
            }
            budget = await collect(full, depth + 1, out, budget);
        } else if (info.isFile() && info.size <= MAX_FILE_BYTES) {
            files.push(name);
            budget -= 1;
        }
    }
    if (files.length > 0) {
        out.set(dir, files);
    }
    return budget;
}

async function readCert(file: string): Promise<IParsedCertFile | null> {
    let info;
    try {
        info = await stat(file);
    } catch {
        return null;
    }
    const cached = certCache.get(file);
    if (cached && cached.mtimeMs === info.mtimeMs && cached.size === info.size) {
        return cached;
    }
    let text: string;
    try {
        text = await readFile(file, 'utf8');
    } catch {
        return null;
    }
    const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
    let leaf: X509Certificate | null = null;
    if (blocks && blocks[0]) {
        try {
            // CA files (chain.pem, ca.cer) parse too but carry no DNS SANs,
            // so they never match a host name below.
            leaf = new X509Certificate(blocks[0]);
        } catch {
            leaf = null;
        }
    }
    const parsed: IParsedCertFile = {
        mtimeMs: info.mtimeMs,
        size: info.size,
        sha256: createHash('sha256').update(text).digest('hex'),
        leaf,
        certCount: blocks?.length ?? 0,
    };
    certCache.set(file, parsed);
    return parsed;
}

async function readKey(file: string): Promise<IParsedKeyFile | null> {
    let info;
    try {
        info = await stat(file);
    } catch {
        return null;
    }
    const cached = keyCache.get(file);
    if (cached && cached.mtimeMs === info.mtimeMs && cached.size === info.size) {
        return cached;
    }
    let spki: string | null = null;
    try {
        const text = await readFile(file, 'utf8');
        if (/-----BEGIN (RSA |EC )?PRIVATE KEY-----/.test(text)) {
            // Only the derived public key is kept; key material stays on disk.
            spki = createPublicKey(text).export({ type: 'spki', format: 'der' }).toString('base64');
        }
    } catch {
        spki = null;
    }
    const parsed: IParsedKeyFile = { mtimeMs: info.mtimeMs, size: info.size, spki };
    keyCache.set(file, parsed);
    return parsed;
}

function spkiOf(cert: X509Certificate): string {
    return cert.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
}
