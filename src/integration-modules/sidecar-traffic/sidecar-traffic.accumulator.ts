/**
 * Per-user byte counters for sidecars whose own counters live in process
 * memory (official sing-box V2Ray API stats, official mita metrics).
 *
 * The sidecar's counters restart at zero whenever the node restarts it (every
 * config change: a user added, removed or limited). The panel already treats
 * "lower than last time" as "the process restarted, count from zero", but
 * the bytes moved between its last poll and the restart would be lost. This
 * accumulator folds the last reading of each process generation into a base,
 * so GET /traffic stays monotonic for the lifetime of the node process, the
 * same cumulative semantics as qWDTT, AWG and olcRTC. A node restart still
 * resets everything to zero, which the panel handles as before.
 *
 * Combined Remnawave X work is AGPL-3.0-only.
 */

export interface ISidecarRawCounter {
    key: string;
    upBytes: number;
    downBytes: number;
}

interface ICounterPair {
    up: number;
    down: number;
}

export class SidecarTrafficAccumulator {
    private readonly base = new Map<string, ICounterPair>();
    private readonly last = new Map<string, ICounterPair>();
    private generationId = 0;

    /** Identifies the current sidecar process; a read started in an older one is dropped. */
    public get generation(): number {
        return this.generationId;
    }

    /**
     * The sidecar process ended (or is about to be replaced): keep what it
     * counted and expect the next one to start from zero.
     */
    public newGeneration(): void {
        for (const [key, value] of this.last) {
            this.addToBase(key, value);
        }
        this.last.clear();
        this.generationId += 1;
    }

    /**
     * Record a full reading of the sidecar's cumulative counters. Returns false
     * (and ignores the reading) when it belongs to an older generation.
     */
    public observe(counters: ISidecarRawCounter[], generation = this.generationId): boolean {
        if (generation !== this.generationId) {
            return false;
        }
        for (const counter of counters) {
            const up = sanitize(counter.upBytes);
            const down = sanitize(counter.downBytes);
            const prev = this.last.get(counter.key);
            if (prev && (up < prev.up || down < prev.down)) {
                // The counter went backwards without us restarting the
                // process (e.g. a crash we did not see): keep the old total.
                this.addToBase(counter.key, prev);
            }
            this.last.set(counter.key, { up, down });
        }
        return true;
    }

    public totals(): ISidecarRawCounter[] {
        const keys = new Set<string>([...this.base.keys(), ...this.last.keys()]);
        const out: ISidecarRawCounter[] = [];
        for (const key of [...keys].sort()) {
            const base = this.base.get(key) ?? { up: 0, down: 0 };
            const last = this.last.get(key) ?? { up: 0, down: 0 };
            out.push({ key, upBytes: base.up + last.up, downBytes: base.down + last.down });
        }
        return out;
    }

    private addToBase(key: string, value: ICounterPair): void {
        const base = this.base.get(key) ?? { up: 0, down: 0 };
        this.base.set(key, { up: base.up + value.up, down: base.down + value.down });
    }
}

function sanitize(value: number): number {
    return Number.isFinite(value) && value > 0 ? Math.floor(value) : 0;
}
