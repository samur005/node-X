#!/bin/sh
# Official SagerNet/sing-box binary is copied by the Dockerfile from the
# singbox stage (GPL-3.0-or-later, additional name restriction). The
# executable keeps the upstream name "sing-box". openssl is used only to
# generate a self-signed AnyTLS certificate when the panel did not provide
# one. No extra capabilities or NAT are needed: egress is a direct outbound.
set -eu

mkdir -p /var/lib/remnawave/singbox
chmod 700 /var/lib/remnawave/singbox || true
echo "[integrations] singbox ready (official sing-box, AnyTLS inbound, direct egress)"
