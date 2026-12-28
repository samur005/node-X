import type { XtlsApi } from '@remnawave/xtls-sdk';
import { digest, jsonWire } from './plain-vless-recovery';
import { validateMixedChallenge, tlsAssetDigest, checkMixedReceipt, type MixedRuntimeChallenge,
    type MixedRuntimeReceipt } from './mixed-runtime-receipt';
import { verifyMixedInboundIdentity } from './mixed-inbound-readback';
import { sameCore, type PlainCoreIncarnation } from './plain-core-incarnation';

function refuse(): never { throw new Error('MIXED_RUNTIME_OBSERVATION_REFUSED'); }
interface Observation {
    sdk: XtlsApi;
    effectiveConfig: () => Promise<unknown>;
    core: () => Promise<PlainCoreIncarnation>;
    assertHeld: () => void;
}
/** Observation only, not a private apply/transport or release authority.
 * The caller must own the real scoped exclusive writer lease and a completed
 * serve witness. A repeated observation must have the same receipt digest. */
export async function observeMixedRuntime(body: unknown, challenge: MixedRuntimeChallenge,
    effectiveConfigDigest: string, nodeVersion: string, nodeIncarnation: string, servedReads: number,
    observation: Observation, prior?: MixedRuntimeReceipt): Promise<MixedRuntimeReceipt> {
    const expected = validateMixedChallenge(body,challenge);
    observation.assertHeld();
    const before = await observation.core();
    const config = jsonWire(await observation.effectiveConfig());
    const configDigest = digest(config);
    const tlsDigest = tlsAssetDigest(config,expected.identities.map(i=>i.tag));
    if (configDigest !== effectiveConfigDigest || tlsDigest !== challenge.tlsDigest) return refuse();
    await verifyMixedInboundIdentity(observation.sdk,expected.identities);
    if (!(await observation.sdk.stats.getSysStats()).isOk ||
        !sameCore(before,await observation.core()) ||
        digest(jsonWire(await observation.effectiveConfig())) !== configDigest) return refuse();
    observation.assertHeld();
    const receipt = Object.freeze({ ...challenge, ...before, effectiveConfigDigest:configDigest,
        observedTlsDigest:tlsDigest, usersDigest:digest(expected.identities), nodeVersion,nodeIncarnation,servedReads });
    checkMixedReceipt(body,challenge,receipt,challenge.assetGeneration);
    if (prior && digest(prior) !== digest(receipt)) return refuse();
    return receipt;
}
