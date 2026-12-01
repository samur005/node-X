#!/bin/sh
# Binary is copied by the Dockerfile from the olcrtc build stage
# (ghostlane-project/olcrtc, Apache-2.0, built unmodified from a pinned tag).
# olcrtc dials the call provider directly over the node's default WAN, so no
# extra packages, NAT or capabilities are needed.

set -eu

mkdir -p /var/lib/remnawave/olcrtc
chmod 700 /var/lib/remnawave/olcrtc || true
echo "[integrations] olcrtc ready (direct egress, loopback /stats)"
