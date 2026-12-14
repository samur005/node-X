import { isIP } from 'node:net';

import {
    type IMieruSidecarConfig,
    MIERU_MTU_MAX,
    MIERU_MTU_MIN,
    validateMieruListenPort,
} from './mieru.types';

/**
 * Builds the JSON form of mita's ServerConfig (protojson field names, see
 * enfein/mieru pkg/appctl/proto/servercfg.proto), which `mita run` reads
 * from MITA_CONFIG_JSON_FILE.
 *
 * Egress stays mita's default: no egress proxies or rules means every
 * connection goes out DIRECT. Users keep allowPrivateIP/allowLoopbackIP
 * unset (false), so clients cannot reach the node's own loopback or LAN.
 */
export function buildMitaServerConfig(config: IMieruSidecarConfig): {
    config: Record<string, unknown>;
    error: string | null;
} {
    const portError = validateMieruListenPort(config.listenPort, config.transport);
    if (portError) {
        return { config: {}, error: portError };
    }
    if (config.users.length === 0) {
        return { config: {}, error: 'mieru has no users to serve' };
    }
    if (config.listen && config.listen !== '0.0.0.0' && config.listen !== '::') {
        if (isIP(config.listen) === 0) {
            return { config: {}, error: `listen address ${config.listen} is not an IP address` };
        }
    }
    if (config.mtu !== undefined && (config.mtu < MIERU_MTU_MIN || config.mtu > MIERU_MTU_MAX)) {
        return {
            config: {},
            error: `MTU ${config.mtu} is out of range [${MIERU_MTU_MIN}, ${MIERU_MTU_MAX}]`,
        };
    }

    const out: Record<string, unknown> = {};
    if (config.listen && config.listen !== '0.0.0.0' && config.listen !== '::') {
        out.listenIPAddress = config.listen;
    }
    out.portBindings = [{ port: config.listenPort, protocol: config.transport }];
    out.users = config.users.map((user) => ({ name: user.name, password: user.password }));
    out.loggingLevel = 'INFO';
    if (config.mtu !== undefined) {
        out.mtu = config.mtu;
    }
    if (config.userHintIsMandatory) {
        out.advancedSettings = { userHintIsMandatory: true };
    }
    if (config.trafficPattern) {
        const pattern: Record<string, unknown> = { seed: config.trafficPattern.seed };
        if (config.trafficPattern.unlockAll) {
            pattern.unlockAll = true;
        }
        out.trafficPattern = pattern;
    }
    return { config: out, error: null };
}
