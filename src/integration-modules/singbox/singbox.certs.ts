/**
 * Materialise AnyTLS certificates for sing-box: panel PEM, node-local
 * files, or a self-signed cert generated with openssl.
 */

import { spawn } from 'node:child_process';
import { access, chmod, mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';

import { DEFAULT_SELF_SIGNED_SNI, type ISingboxAnytlsInbound } from './singbox.types';

export const DEFAULT_SINGBOX_CONFIG_DIR = '/var/lib/remnawave/singbox';

export interface ISingboxTlsFiles {
    certificatePath: string;
    keyPath: string;
}

export async function materializeAnytlsTls(
    inbound: ISingboxAnytlsInbound,
    configDir: string,
): Promise<ISingboxTlsFiles> {
    await mkdir(configDir, { recursive: true, mode: 0o700 });

    if (inbound.tls.certificatePath && inbound.tls.keyPath) {
        await assertReadable(inbound.tls.certificatePath, 'certificate');
        await assertReadable(inbound.tls.keyPath, 'key');
        return {
            certificatePath: inbound.tls.certificatePath,
            keyPath: inbound.tls.keyPath,
        };
    }

    const certificatePath = path.join(configDir, 'anytls-cert.pem');
    const keyPath = path.join(configDir, 'anytls-key.pem');

    if (inbound.tls.certificate?.trim() && inbound.tls.key?.trim()) {
        await writeFile(certificatePath, inbound.tls.certificate, { mode: 0o600 });
        await writeFile(keyPath, inbound.tls.key, { mode: 0o600 });
        await chmod(certificatePath, 0o600);
        await chmod(keyPath, 0o600);
        return { certificatePath, keyPath };
    }

    const sni = inbound.tls.serverName?.trim() || DEFAULT_SELF_SIGNED_SNI;
    await generateSelfSigned(sni, certificatePath, keyPath);
    return { certificatePath, keyPath };
}

async function assertReadable(filePath: string, label: string): Promise<void> {
    try {
        await access(filePath);
    } catch {
        throw new Error(`AnyTLS ${label} file not found: ${filePath}`);
    }
}

function generateSelfSigned(sni: string, certificatePath: string, keyPath: string): Promise<void> {
    const cn = sanitizeCn(sni);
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
                        'openssl is required to generate a self-signed AnyTLS certificate, and it was not found on this node',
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
                    `openssl failed to generate a self-signed AnyTLS certificate (exit ${code ?? '?'})${
                        stderr.trim() ? `: ${stderr.trim()}` : ''
                    }`,
                ),
            );
        });
    });
}

function sanitizeCn(sni: string): string {
    // openssl -subj is a slash-separated DN. Keep the CN a hostname-like
    // token so a crafted SNI cannot inject extra DN fields.
    const cleaned = sni.replace(/[/\\]/g, '').trim();
    return cleaned || DEFAULT_SELF_SIGNED_SNI;
}
