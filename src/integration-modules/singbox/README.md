# Remnawave X sing-box integration

This supervisor runs the **official** [sing-box](https://github.com/SagerNet/sing-box)
binary (`/usr/local/bin/sing-box`) as a sidecar next to Xray. Combined Remnawave X
work is AGPL-3.0-only. sing-box itself is GPL-3.0-or-later with an additional
restriction: a derivative may not use the name. We do not rebrand the executable
or vendor its source as if it were our core.

Pinned release: **v1.14.7** (linux-amd64 / linux-arm64 official tarballs, SHA-256
recorded in `docker/Dockerfile`).

## Inbounds

One sing-box process, one `config.json`, one `direct` outbound (no TUN, no
MASQUERADE, no extra `NET_ADMIN`). Both come from the same
`POST /node/singbox/sync` payload (`internals.integrations.singbox`), which
has an `anytls` and a `naive` section; either may be `null`.

- **AnyTLS**: TCP, default port 56010, never :443.
- **naive**: default port 56012, never :443. `network` is `tcp` (HTTP/2),
  `udp` (HTTP/3 over QUIC) or `both` on the same port (sing-box default when
  `network` is omitted). Users are sent as `{ name, password }` and written as
  sing-box `username` / `password`. Optional `quicCongestionControl`
  (`bbr`, `cubic`, `reno`). TLS sources are the same as AnyTLS: panel PEM,
  node-local files, or a self-signed certificate (test use only: real naive
  clients expect a valid certificate).

Both inbounds egress `direct`, but a client cannot reach the node's loopback
or private networks: a `resolve` rule followed by `ip_is_private` -> `reject`,
scoped to the `anytls-in` and `naive-in` tags (a local DNS server is added for
the resolve step). Before this, AnyTLS clients could reach loopback.

mieru is not an inbound here: it is the official `mita` binary, supervised
as its own sidecar. TrustTunnel, when added, will be a separate official binary too.

## Files

- Config: `/var/lib/remnawave/singbox/config.json`
- AnyTLS cert/key (when the panel sends PEM or asks for self-signed):
  `/var/lib/remnawave/singbox/anytls-cert.pem`, `anytls-key.pem`
- naive cert/key: `naive-cert.pem`, `naive-key.pem`
- Env overrides: `SINGBOX_BIN`, `SINGBOX_CONFIG_DIR`

A taken listen port fails the sync with `TCP port N is already in use` (or
`UDP port N ...` for the naive QUIC listener). The probe runs only while our
own sing-box is not running, so a re-sync of an unchanged config keeps the
process.
