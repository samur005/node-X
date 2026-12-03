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

### naive: certificate auto-discovery (`tls.auto`)

With `tls: { enabled: true, auto: true, serverName?, autoDomains? }` the node
looks for an existing certificate instead of receiving one:

- Names: `serverName` (SNI) first, then `autoDomains` (the panel sends the
  public host names of this node). IP addresses are never matched.
- Where (in this order; `SINGBOX_CERT_SEARCH_PATHS=/a:/b` is searched first):
  `/etc/letsencrypt/live` (certbot, also what remnawave-reverse-proxy uses,
  wildcard and `-0001` lineages included), `/root/.acme.sh` and `~/.acme.sh`
  (`<domain>/`, `<domain>_ecc/`), `/acme.sh`, Caddy storage
  (`/var/lib/caddy/.local/share/caddy/certificates`,
  `/root/.local/share/caddy/certificates`, `/data/caddy/certificates`,
  `/var/lib/remnawave/caddy-data/caddy/certificates`), `/etc/nginx/ssl`,
  `/etc/remnawave/certs`, `/var/lib/remnawave/certs`.
- Rules: exact DNS SAN beats a wildcard (`*.parent` covers one label); expired
  and not-yet-valid certificates are skipped; the private key must belong to
  the certificate (public keys compared); longest validity wins, then a full
  chain over a bare leaf.
- No fallback: when nothing matches, the naive inbound is not started and
  the sync / status report why (what was searched, what was skipped). If
  AnyTLS is enabled it keeps running without naive.
- Renewals: files are re-read when mtime/size change; the lookup runs on every
  sync and every 6 h (`SINGBOX_CERT_RECHECK_MS`). sing-box is restarted only
  when the chosen file or its content changed.
- Status `inbounds.naive.certificate`: chosen `certificatePath`, `keyPath`,
  matched `domain`, `wildcard`, `notAfter`, `subject`, `issuer` (never key
  contents).

node-X runs in Docker, so the certificate directory must be mounted into the
container, read-only is enough. `/etc/letsencrypt/live` holds symlinks into
`archive/`, so mount the whole directory:

```yaml
services:
  remnanode:
    volumes:
      - /etc/letsencrypt:/etc/letsencrypt:ro
      # acme.sh:  - /root/.acme.sh:/root/.acme.sh:ro
      # Caddy (same compose file): - caddy_data:/var/lib/remnawave/caddy-data:ro
```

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
