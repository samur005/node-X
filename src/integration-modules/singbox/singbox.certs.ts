/**
 * Materialise AnyTLS and naive certificates for sing-box: panel PEM, node-local
 * files, a certificate found on the node (tls.auto for naive and AnyTLS, see
 * singbox.autocert.ts), or a self-signed cert generated with openssl.
 */

import { spawn } from 'node:child_process';
import { access, chmod, mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';

import { discoverCertificate, type IAutoCertCandidate } from './singbox.autocert';
import {
    DEFAULT_NAIVE_SELF_SIGNED_SNI,
    DEFAULT_SELF_SIGNED_SNI,
    type ISingboxAnytlsInbound,
    type ISingboxNaiveInbound,
    type ISingboxTls,
} from './singbox.types';

export const DEFAULT_SINGBOX_CONFIG_DIR = '/var/lib/remnawave/singbox';

export interface ISingboxTlsFiles {
    certificatePath: string;
    keyPath: string;
    /** Set when the certificate was discovered on the node (tls.auto). */
    auto?: IAutoCertCandidate;
}

interface ITlsKind {
    /** File prefix inside the config dir, e.g. "anytls" -> anytls-cert.pem */
    prefix: string;
    /** Name in error messages */
    label: string;
    defaultSni: string;
}

const ANYTLS_KIND: ITlsKind = {
    prefix: 'anytls',
    label: 'AnyTLS',
    defaultSni: DEFAULT_SELF_SIGNED_SNI,
};

const NAIVE_KIND: ITlsKind = {
    prefix: 'naive',
    label: 'naive',
    defaultSni: DEFAULT_NAIVE_SELF_SIGNED_SNI,
};

export function materializeAnytlsTls(
    inbound: ISingboxAnytlsInbound,
    configDir: string,
    discover: typeof discoverCertificate = discoverCertificate,
): Promise<ISingboxTlsFiles> {
    if (inbound.tls.auto) {
        // Same as naive: no silent self-signed fallback. Subscription links of
        // an `auto` listener do not carry insecure=1, so a self-signed
        // certificate would make every verifying client fail.
        // Without a manual SNI the node may pick the certificate itself (the
        // valid one with the latest expiry that has a concrete host name) and
        // reports its domain in the status, so the panel can use it as SNI.
        const serverName = inbound.tls.serverName?.trim() ?? '';
        return discoverAutoTls(
            [serverName, ...(inbound.tls.autoDomains ?? [])],
            ANYTLS_KIND,
            discover,
            { primary: serverName, fallback: !serverName },
        );
    }
    return materializeTls(inbound.tls, configDir, ANYTLS_KIND);
}

export async function materializeNaiveTls(
    inbound: ISingboxNaiveInbound,
    configDir: string,
    discover: typeof discoverCertificate = discoverCertificate,
): Promise<ISingboxTlsFiles> {
    if (inbound.tls.auto) {
        // Never falls back to PEM, files or self-signed: a silently
        // self-signed naive listener would just fail every client.
        // Same as AnyTLS: without a manual SNI, when no name matches, the node
        // picks the valid certificate with the latest expiry that has a concrete
        // host name and reports its domain in the status for the panel's links.
        const serverName = inbound.tls.serverName?.trim() ?? '';
        return discoverAutoTls(
            [serverName, ...(inbound.tls.autoDomains ?? [])],
            NAIVE_KIND,
            discover,
            { primary: serverName, fallback: !serverName },
        );
    }
    return materializeTls(inbound.tls, configDir, NAIVE_KIND);
}

/** tls.auto (AnyTLS or naive): use a certificate found on the node, or throw with the reason. */
async function discoverAutoTls(
    wanted: string[],
    kind: ITlsKind,
    discover: typeof discoverCertificate,
    options: { primary?: string; fallback?: boolean } = {},
): Promise<ISingboxTlsFiles> {
    const result = await discover(wanted, options);
    if (!result.chosen) {
        throw new Error(`${kind.label}: ${result.error ?? 'no certificate found on the node'}`);
    }
    return {
        certificatePath: result.chosen.certificatePath,
        keyPath: result.chosen.keyPath,
        auto: result.chosen,
    };
}

async function materializeTls(
    tls: ISingboxTls,
    configDir: string,
    kind: ITlsKind,
): Promise<ISingboxTlsFiles> {
    await mkdir(configDir, { recursive: true, mode: 0o700 });

    if (tls.certificatePath && tls.keyPath) {
        await assertReadable(tls.certificatePath, 'certificate', kind);
        await assertReadable(tls.keyPath, 'key', kind);
        return {
            certificatePath: tls.certificatePath,
            keyPath: tls.keyPath,
        };
    }

    const certificatePath = path.join(configDir, `${kind.prefix}-cert.pem`);
    const keyPath = path.join(configDir, `${kind.prefix}-key.pem`);

    if (tls.certificate?.trim() && tls.key?.trim()) {
        await writeFile(certificatePath, tls.certificate, { mode: 0o600 });
        await writeFile(keyPath, tls.key, { mode: 0o600 });
        await chmod(certificatePath, 0o600);
        await chmod(keyPath, 0o600);
        return { certificatePath, keyPath };
    }

    const sni = tls.serverName?.trim() || kind.defaultSni;
    await generateSelfSigned(sni, certificatePath, keyPath, kind);
    return { certificatePath, keyPath };
}

async function assertReadable(filePath: string, label: string, kind: ITlsKind): Promise<void> {
    try {
        await access(filePath);
    } catch {
        throw new Error(`${kind.label} ${label} file not found: ${filePath}`);
    }
}

function generateSelfSigned(
    sni: string,
    certificatePath: string,
    keyPath: string,
    kind: ITlsKind,
): Promise<void> {
    const cn = sanitizeCn(sni, kind.defaultSni);
    return new Promise((resolve, reject) => {
        const args = [
            'req',
            '-x509',
            '-newkey',
            'ec',
            '-pkeyopt',
            'ec_paramgen_curve:P-256',
            '-nodes',
            '-days',
            '3650',
            '-keyout',
            keyPath,
            '-out',
            certificatePath,
            '-subj',
            `/CN=${cn}`,
        ];
        const child = spawn('openssl', args, { stdio: ['ignore', 'pipe', 'pipe'] });
        let stderr = '';
        child.stderr?.on('data', (buf: Buffer) => {
            stderr += buf.toString('utf8');
        });
        child.on('error', (error) => {
            if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
                reject(
                    new Error(
                        `openssl is required to generate a self-signed ${kind.label} certificate, and it was not found on this node`,
                    ),
                );
                return;
            }
            reject(error);
        });
        child.on('exit', (code) => {
            if (code === 0) {
                void chmod(certificatePath, 0o600)
                    .then(() => chmod(keyPath, 0o600))
                    .then(() => resolve())
                    .catch(reject);
                return;
            }
            reject(
                new Error(
                    `openssl failed to generate a self-signed ${kind.label} certificate (exit ${code ?? '?'})${
                        stderr.trim() ? `: ${stderr.trim()}` : ''
                    }`,
                ),
            );
        });
    });
}

function sanitizeCn(sni: string, fallback: string): string {
    // openssl -subj is a slash-separated DN. Keep the CN a hostname-like
    // token so a crafted SNI cannot inject extra DN fields.
    const cleaned = sni.replace(/[/\\]/g, '').trim();
    return cleaned || fallback;
}
