/**
 * Per-user traffic from the official mita metrics. `mita get metrics` asks
 * the running server over its management socket and prints one JSON
 * document; user counters sit under "users": { NAME: { UploadBytes,
 * DownloadBytes } } (UploadBytes = client to server). They are cumulative for
 * the mita process.
 *
 * Combined Remnawave X work is AGPL-3.0-only.
 */

export interface IMieruUserCounter {
    name: string;
    upBytes: number;
    downBytes: number;
}

/** Path mita 3.40.0 hard-codes for its periodic metrics dump (reloaded at start). */
export const MITA_METRICS_DUMP_FILE = '/var/lib/mita/metrics.pb';

export function parseMitaMetrics(output: string): IMieruUserCounter[] | null {
    const start = output.indexOf('{');
    const end = output.lastIndexOf('}');
    if (start < 0 || end <= start) {
        return null;
    }
    let parsed: unknown;
    try {
        parsed = JSON.parse(output.slice(start, end + 1));
    } catch {
        return null;
    }
    if (!parsed || typeof parsed !== 'object') {
        return null;
    }
    const users = (parsed as { users?: unknown }).users;
    if (!users || typeof users !== 'object') {
        return [];
    }
    const out: IMieruUserCounter[] = [];
    for (const [name, raw] of Object.entries(users as Record<string, unknown>)) {
        if (!name || !raw || typeof raw !== 'object') {
            continue;
        }
        const group = raw as Record<string, unknown>;
        out.push({
            name,
            upBytes: counter(group.UploadBytes),
            downBytes: counter(group.DownloadBytes),
        });
    }
    return out.sort((a, b) => a.name.localeCompare(b.name));
}

function counter(value: unknown): number {
    return typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.floor(value) : 0;
}
