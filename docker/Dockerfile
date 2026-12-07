# syntax=docker/dockerfile:1.7

FROM node:24.22-trixie-slim AS build

WORKDIR /opt/app

COPY package*.json ./
RUN npm ci --prefer-offline --no-audit --no-fund

COPY . .

RUN npm run build \
    && npm run trace \
    && find dist/node_modules/@lmdb -name '*.node' ! -name 'node.napi.glibc.node' -delete \
    && ARCH=$([ "$(uname -m)" = aarch64 ] && echo linux-arm64 || echo linux-x64) \
    && find dist/node_modules/nftables-napi/prebuilds -name '*.musl.node' -delete \
    && find dist/node_modules/nftables-napi/prebuilds -mindepth 1 -maxdepth 1 -type d ! -name "$ARCH" -exec rm -rf {} + \
    && chmod +x dist/cli.js


FROM alpine:3.21 AS xray

ARG XRAY_CORE_VERSION=v26.11.9
ARG UPSTREAM_REPO=XTLS
ARG TARGETARCH

RUN apk add --no-cache curl \
    && case "${TARGETARCH}" in \
        amd64) ARCHIVE='Xray-linux-64.zip' ;; \
        arm64) ARCHIVE='Xray-linux-arm64-v8a.zip' ;; \
    esac \
    && BASE="https://github.com/${UPSTREAM_REPO}/Xray-core/releases/download/${XRAY_CORE_VERSION}" \
    && curl -fsSL -o "/tmp/${ARCHIVE}" "${BASE}/${ARCHIVE}" \
    && curl -fsSL -o /tmp/xray.dgst "${BASE}/${ARCHIVE}.dgst" \
    && echo "$(awk '/^SHA2-256=/ { print $2 }' /tmp/xray.dgst)  /tmp/${ARCHIVE}" | sha256sum -c - \
    && unzip -q "/tmp/${ARCHIVE}" -d /tmp/xray \
    && install -m 755 /tmp/xray/xray /usr/local/bin/xray \
    && install -d /usr/local/share/xray \
    && install -m 644 /tmp/xray/geoip.dat /usr/local/share/xray/geoip.dat \
    && install -m 644 /tmp/xray/geosite.dat /usr/local/share/xray/geosite.dat \
    && rm -rf "/tmp/${ARCHIVE}" /tmp/xray /tmp/xray.dgst


FROM alpine:3.21 AS asn

ARG ASN_LMDB_URL=https://github.com/remnawave/asn-index/releases/latest/download/asn-prefixes.lmdb.zst

RUN apk add --no-cache zstd

ADD ${ASN_LMDB_URL} /tmp/asn-prefixes.lmdb.zst

RUN mkdir -p /usr/local/share/asn \
    && zstd -d /tmp/asn-prefixes.lmdb.zst -o /usr/local/share/asn/asn-prefixes.lmdb \
    && chmod 644 /usr/local/share/asn/asn-prefixes.lmdb \
    && rm -f /tmp/asn-prefixes.lmdb.zst


FROM alpine:3.21 AS geocheck

ARG GEOCHECK_VERSION=0.3.0
ARG GEOCHECK_RELEASE_URL=https://github.com/remnawave/geocheck/releases/download
ARG TARGETARCH

RUN apk add --no-cache curl \
    && cd /tmp \
    && ARCHIVE="geocheck_linux_${TARGETARCH}.tar.gz" \
    && curl -fsSL -O "${GEOCHECK_RELEASE_URL}/v${GEOCHECK_VERSION}/${ARCHIVE}" \
    && curl -fsSL -O "${GEOCHECK_RELEASE_URL}/v${GEOCHECK_VERSION}/checksums.txt" \
    && grep "  ${ARCHIVE}\$" checksums.txt | sha256sum -c - \
    && tar -xzf "${ARCHIVE}" geocheck \
    && install -m 0755 geocheck /usr/local/bin/geocheck \
    && rm -rf /tmp/*



FROM golang:1.25-bookworm AS qwdtt

# ghcr.io/samur005/node-x sidecar: SpaceNeuroX/proxy-turn-vk-android (GPL-3.0)
# pinned and patched by scripts/build-qwdtt.sh (same pin as samur005/3s-ui).
ARG TARGETARCH
WORKDIR /build
COPY scripts/build-qwdtt.sh /build/scripts/build-qwdtt.sh
COPY scripts/patches /build/scripts/patches
RUN chmod +x /build/scripts/build-qwdtt.sh \
    && mkdir -p /out \
    && GOOS=linux GOARCH=${TARGETARCH} /build/scripts/build-qwdtt.sh /out/qwdtt


FROM golang:1.25-bookworm AS awg

# Remnawave X AmneziaWG sidecar. Runtime ported from samur005/3s-ui wgserver
# (GPL-3.0). Engine: github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20260828 (MIT).
ARG TARGETARCH
WORKDIR /build
COPY sidecar/awg /build
RUN mkdir -p /out \
    && CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -o /out/awg ./cmd/awg


FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS olcrtc

# Remnawave X olcRTC sidecar: ghostlane-project/olcrtc (Apache-2.0), built
# unmodified from a pinned release tag; the commit is checked so a moved tag
# fails the build. Pure Go, cross-compiled for TARGETARCH.
ARG OLCRTC_VERSION=v0.15.1
ARG OLCRTC_COMMIT=42dd44d28883bd42d31dbed9fee5313599a23406
ARG TARGETARCH
RUN git clone --quiet --depth 1 --branch "${OLCRTC_VERSION}" \
        https://github.com/ghostlane-project/olcrtc.git /src \
    && cd /src \
    && test "$(git rev-parse HEAD)" = "${OLCRTC_COMMIT}" \
    && mkdir -p /out \
    && CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} \
        go build -trimpath -ldflags "-s -w" -o /out/olcrtc ./cmd/olcrtc \
    && install -m 644 LICENSE /out/LICENSE \
    && install -m 644 NOTICE /out/NOTICE \
    && rm -rf /src /root/go/pkg/mod /root/.cache/go-build




FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS singbox

# SagerNet/sing-box (GPL-3.0-or-later, additional name restriction: a
# derivative may not use the name). Remnawave X calls this the "Remnawave X
# sing-box integration"; the executable keeps the upstream name.
#
# The official release tarball is downloaded and checked as before, for
# LICENSE and libcronet.so (same tag, same cronet-go pin). The executable is
# built from the UNMODIFIED source of the same tag (commit checked, so a moved
# tag fails the build) with the upstream release build tags of the linux
# purego variant (release/DEFAULT_BUILD_TAGS + with_purego, the variant the
# official linux tarball ships) plus the upstream-supported with_v2ray_api
# tag: official releases leave it out, and its V2Ray API StatsService is the
# only per-user traffic counter sing-box offers. Pure Go (CGO_ENABLED=0),
# cross-compiled for TARGETARCH.
ARG SINGBOX_VERSION=1.14.7
ARG SINGBOX_COMMIT=36c518d82febfc36a2ce65ab5557ab14948e9afa
ARG SINGBOX_AMD64_SHA256=f75e976ec0159c7d4734708d66247303a3f5c923614aa37c5764bfd82e57b97a
ARG SINGBOX_ARM64_SHA256=281d1ac13395622b14c79db146403fdae6d16b1eb7ac421dfbc29e55a6e0d54a
ARG SINGBOX_EXTRA_TAGS=with_purego,with_v2ray_api
ARG TARGETARCH

RUN case "${TARGETARCH}" in \
        amd64) ARCHIVE="sing-box-${SINGBOX_VERSION}-linux-amd64.tar.gz"; SHA="${SINGBOX_AMD64_SHA256}" ;; \
        arm64) ARCHIVE="sing-box-${SINGBOX_VERSION}-linux-arm64.tar.gz"; SHA="${SINGBOX_ARM64_SHA256}" ;; \
        *) echo "unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL -o "/tmp/${ARCHIVE}" \
        "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/${ARCHIVE}" \
    && echo "${SHA}  /tmp/${ARCHIVE}" | sha256sum -c - \
    && mkdir -p /tmp/singbox /out \
    && tar -xzf "/tmp/${ARCHIVE}" -C /tmp/singbox --strip-components=1 \
    && install -m 644 /tmp/singbox/LICENSE /out/LICENSE \
    && test -f /tmp/singbox/libcronet.so \
    && install -m 644 /tmp/singbox/libcronet.so /out/libcronet.so \
    && rm -rf /tmp/singbox "/tmp/${ARCHIVE}" \
    && git clone --quiet --depth 1 --branch "v${SINGBOX_VERSION}" \
        https://github.com/SagerNet/sing-box.git /src \
    && cd /src \
    && test "$(git rev-parse HEAD)" = "${SINGBOX_COMMIT}" \
    && TAGS="$(cat release/DEFAULT_BUILD_TAGS),${SINGBOX_EXTRA_TAGS}" \
    && CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} GOTOOLCHAIN=auto \
        go build -trimpath -tags "${TAGS}" \
        -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=${SINGBOX_VERSION}' $(cat release/LDFLAGS) -s -w -buildid=" \
        -o /out/sing-box ./cmd/sing-box \
    && cd / \
    && rm -rf /src /root/go/pkg/mod /root/.cache/go-build


FROM debian:trixie-slim AS mita

# Official enfein/mieru server release (GPL-3.0), installed unmodified as
# /usr/local/bin/mita. Remnawave X runs it as a separate process for its
# mieru integration; checksums are the upstream .sha256.txt values.
ARG MITA_VERSION=3.40.0
ARG MITA_AMD64_SHA256=635dc431d5847cbd9567ed525ea55cc924949785617c6a5396bdd694917342a7
ARG MITA_ARM64_SHA256=98d349cc21ea4d4a79a31c25eabdd39af4a7f6f3cf9f7d7a0a3eebda9ab70d76
# The tarball carries only the binary; the GPL-3.0 text comes from the same tag.
ARG MITA_LICENSE_SHA256=3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986
ARG TARGETARCH

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && case "${TARGETARCH}" in \
        amd64) ARCHIVE="mita_${MITA_VERSION}_linux_amd64.tar.gz"; SHA="${MITA_AMD64_SHA256}" ;; \
        arm64) ARCHIVE="mita_${MITA_VERSION}_linux_arm64.tar.gz"; SHA="${MITA_ARM64_SHA256}" ;; \
        *) echo "unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL -o "/tmp/${ARCHIVE}" \
        "https://github.com/enfein/mieru/releases/download/v${MITA_VERSION}/${ARCHIVE}" \
    && echo "${SHA}  /tmp/${ARCHIVE}" | sha256sum -c - \
    && mkdir -p /tmp/mita /out \
    && tar -xzf "/tmp/${ARCHIVE}" -C /tmp/mita \
    && install -m 755 /tmp/mita/mita /out/mita \
    && curl -fsSL -o /out/LICENSE \
        "https://raw.githubusercontent.com/enfein/mieru/v${MITA_VERSION}/LICENSE" \
    && echo "${MITA_LICENSE_SHA256}  /out/LICENSE" | sha256sum -c - \
    && rm -rf /tmp/mita "/tmp/${ARCHIVE}" /var/lib/apt/lists/*


FROM scratch AS integration-bin


FROM node:24.22-trixie-slim

ARG S6_OVERLAY_VERSION=3.2.3.2

LABEL org.opencontainers.image.title="Remnawave X Node"
LABEL org.opencontainers.image.description="Remnawave X Node with built-in XRay Core, qWDTT, AmneziaWG, olcRTC, sing-box (built from official source with with_v2ray_api) and official mieru (mita) sidecars"
LABEL org.opencontainers.image.url="https://github.com/samur005/node-X"
LABEL org.opencontainers.image.source="https://github.com/samur005/node-X"
LABEL org.opencontainers.image.vendor="Remnawave X"
LABEL org.opencontainers.image.licenses="AGPL-3.0"
LABEL org.opencontainers.image.documentation="https://docs.rw"

WORKDIR /opt/app

COPY --from=build /opt/app/dist ./dist

COPY --from=xray /usr/local/bin/xray /usr/local/bin/xray
COPY --from=xray /usr/local/share/xray/geoip.dat /usr/local/share/xray/geoip.dat
COPY --from=xray /usr/local/share/xray/geosite.dat /usr/local/share/xray/geosite.dat
COPY --from=asn /usr/local/share/asn /usr/local/share/asn
COPY --from=geocheck /usr/local/bin/geocheck /usr/local/bin/geocheck
COPY --from=qwdtt /out/qwdtt /usr/local/bin/qwdtt
COPY --from=awg /out/awg /usr/local/bin/awg
COPY --from=olcrtc /out/olcrtc /usr/local/bin/olcrtc
COPY --from=olcrtc /out/LICENSE /usr/local/share/licenses/olcrtc/LICENSE
COPY --from=olcrtc /out/NOTICE /usr/local/share/licenses/olcrtc/NOTICE
COPY --from=singbox /out/sing-box /usr/local/bin/sing-box
COPY --from=singbox /out/LICENSE /usr/local/share/licenses/sing-box/LICENSE
COPY --from=singbox /out/libcronet.so /usr/local/lib/libcronet.so
COPY --from=mita /out/mita /usr/local/bin/mita
COPY --from=mita /out/LICENSE /usr/local/share/licenses/mieru/LICENSE

COPY docker/rootfs/ /

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates wget xz-utils \
    && S6_ARCH="$(uname -m)" \
    && wget -qO /tmp/s6-noarch.tar.xz "https://github.com/just-containers/s6-overlay/releases/download/v${S6_OVERLAY_VERSION}/s6-overlay-noarch.tar.xz" \
    && wget -qO /tmp/s6-arch.tar.xz "https://github.com/just-containers/s6-overlay/releases/download/v${S6_OVERLAY_VERSION}/s6-overlay-${S6_ARCH}.tar.xz" \
    && xz -dc /tmp/s6-noarch.tar.xz | tar -C / -xpf - \
    && xz -dc /tmp/s6-arch.tar.xz | tar -C / -xpf - \
    && rm -f /tmp/s6-noarch.tar.xz /tmp/s6-arch.tar.xz \
    && mkdir -p /var/log/xray /var/lib/remnawave/qwdtt /var/lib/remnawave/awg /var/lib/remnawave/olcrtc /var/lib/remnawave/singbox /var/lib/remnawave/mieru \
    && chmod 700 /var/lib/remnawave/qwdtt /var/lib/remnawave/awg /var/lib/remnawave/olcrtc /var/lib/remnawave/singbox /var/lib/remnawave/mieru \
    && echo /usr/local/lib > /etc/ld.so.conf.d/sing-box.conf \
    && ldconfig \
    && chmod +x /etc/s6-overlay/scripts/init-env.sh \
        /etc/s6-overlay/s6-rc.d/xray/run \
        /etc/s6-overlay/s6-rc.d/xray-log/run \
    && ln -s /usr/local/bin/xray /usr/local/bin/rw-core \
    && ln -s /opt/app/dist/cli.js /usr/local/bin/cli \
    && printf '#!/bin/sh\ntail -n +1 -f /var/log/xray/current\n' > /usr/local/bin/xlogs \
    && printf '#!/bin/sh\ntail -n +1 -f /var/log/xray/current\n' > /usr/local/bin/xerrors \
    && chmod +x /usr/local/bin/xlogs /usr/local/bin/xerrors \
    && apt-get purge -y --auto-remove xz-utils \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
        /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
        /usr/local/include/node

ARG INTEGRATIONS="qwdtt,awg,olcrtc,singbox,mieru"

RUN --mount=type=bind,source=docker/integrations,target=/mnt/integrations \
    --mount=type=bind,from=integration-bin,target=/mnt/bin \
    sh /mnt/integrations/install.sh "${INTEGRATIONS}"

ENV NODE_ENV=production
ENV NODE_OPTIONS="--max-http-header-size=65536"
ENV UV_THREADPOOL_SIZE=24
ENV XRAY_JSON_STRICT=true
ENV S6_VERBOSITY=1

ENTRYPOINT ["/init"]

CMD ["/command/with-contenv", "node", "dist/main.js"]
