# Remnawave X sing-box integration

This supervisor runs the **official** [sing-box](https://github.com/SagerNet/sing-box)
binary (`/usr/local/bin/sing-box`) as a sidecar next to Xray. Combined Remnawave X
work is AGPL-3.0-only. sing-box itself is GPL-3.0-or-later with an additional
restriction: a derivative may not use the name. We do not rebrand the executable
or vendor its source as if it were our core.

Pinned release: **v1.14.7** (linux-amd64 / linux-arm64 official tarballs, SHA-256
recorded in `docker/Dockerfile`).

## Inbounds

v1 starts one AnyTLS inbound (TCP, default port 56010, never :443). Traffic
leaves via sing-box's `direct` outbound — no TUN, no MASQUERADE, no extra
`NET_ADMIN`.

The same process is meant to grow a **naive** inbound later, from the same
`POST /node/singbox/sync` payload (`internals.integrations.singbox`). Official
sing-box has no mieru inbound, so **mieru** runs as the official `mita` binary
in its own integration (`src/integration-modules/mieru`). TrustTunnel, when
added, will be a separate official binary too.

## Files

- Config: `/var/lib/remnawave/singbox/config.json`
- AnyTLS cert/key (when the panel sends PEM or asks for self-signed):
  `/var/lib/remnawave/singbox/anytls-cert.pem`, `anytls-key.pem`
- Env override: `SINGBOX_BIN`

A taken listen port fails the sync with `TCP port N is already in use`.
