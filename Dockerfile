# Multi-stage hardened production build for httpccache (C++23)
#
# Default zero-dependency HTTP/1.1 build (zero OpenSSL / nghttp2 linkage):
#   docker build -t httpccache:3.0.2 .
#
# Opt-in native TLS 1.3 ingress + upstream HTTPS/mTLS:
#   docker build --build-arg ENABLE_TLS=ON -t httpccache:3.0.2-tls .
#
# Opt-in TLS 1.3 + HTTP/2 ingress & upstream multiplexing (ENABLE_H2=ON automatically enables TLS):
#   docker build --build-arg ENABLE_H2=ON -t httpccache:3.0.2-h2 .
#
# Minimal distroless runtime image (zero /bin/sh, zero apt/dpkg, unprivileged nonroot):
#   docker build --target runtime-distroless -t httpccache:3.0.2-distroless .
#   docker build --target runtime-distroless --build-arg ENABLE_H2=ON -t httpccache:3.0.2-h2-distroless .
#
# Benchmark/loadgen tools image:
#   docker build --target tools -t httpccache:tools .
#
# Production supply-chain hardening (immutable base-image digest pinning):
#   Pass verified SHA-256 digests in CI/CD so builds are bit-reproducible:
#     docker build \
#       --build-arg BASE_IMAGE=debian:trixie-slim@sha256:<digest> \
#       --build-arg DISTROLESS_BUILDER_IMAGE=gcc:14-bookworm@sha256:<digest> \
#       --build-arg DISTROLESS_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:<digest> \
#       -t httpccache:prod .
#   Inspect current upstream multi-arch digests with:
#     docker buildx imagetools inspect debian:trixie-slim
#     docker buildx imagetools inspect gcr.io/distroless/cc-debian12:nonroot
ARG BASE_IMAGE=debian:trixie-slim
ARG DISTROLESS_BUILDER_IMAGE=gcc:14-bookworm
ARG DISTROLESS_IMAGE=gcr.io/distroless/cc-debian12:nonroot
ARG ENABLE_TLS=OFF
ARG ENABLE_H2=OFF

FROM ${BASE_IMAGE} AS builder

ARG ENABLE_TLS=OFF
ARG ENABLE_H2=OFF

RUN set -eu; \
    effective_tls="${ENABLE_TLS}"; \
    if [ "${ENABLE_H2}" = "ON" ]; then effective_tls="ON"; fi; \
    extra_pkgs=""; \
    if [ "${effective_tls}" = "ON" ]; then extra_pkgs="${extra_pkgs} libssl-dev"; fi; \
    if [ "${ENABLE_H2}" = "ON" ]; then extra_pkgs="${extra_pkgs} libnghttp2-dev pkg-config"; fi; \
    apt-get update && apt-get install -y --no-install-recommends \
        g++ \
        cmake \
        make \
        ${extra_pkgs} \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt CMakePresets.json ./
COPY src/ src/
COPY tools/ tools/

# HTTPCCACHE_HARDENING=ON enables Full RELRO, explicit PIE, NX stack, -fstack-protector-strong,
# -fstack-clash-protection, -D_FORTIFY_SOURCE=3, -D_GLIBCXX_ASSERTIONS, and compiler-supported
# auto-var zero-initialization / control-flow integrity flags.
RUN set -eu; \
    effective_tls="${ENABLE_TLS}"; \
    if [ "${ENABLE_H2}" = "ON" ]; then effective_tls="ON"; fi; \
    cmake -S . -B /build \
        -DCMAKE_BUILD_TYPE=Release \
        -DHTTPCCACHE_BUILD_TESTS=OFF \
        -DHTTPCCACHE_BUILD_TOOLS=ON \
        -DHTTPCCACHE_HARDENING=ON \
        -DHTTPCCACHE_ENABLE_TLS="${effective_tls}" \
        -DHTTPCCACHE_ENABLE_H2="${ENABLE_H2}" \
        -DCMAKE_INTERPROCEDURAL_OPTIMIZATION=ON \
    && cmake --build /build -j"$(nproc)" --target httpccache bench_origin loadgen

# Optional benchmark/loadgen tools stage (omitted from minimal runtime image; unprivileged uid=65532)
FROM ${BASE_IMAGE} AS tools

ARG ENABLE_TLS=OFF
ARG ENABLE_H2=OFF

RUN set -eu; \
    effective_tls="${ENABLE_TLS}"; \
    if [ "${ENABLE_H2}" = "ON" ]; then effective_tls="ON"; fi; \
    if [ "${effective_tls}" = "ON" ]; then \
        apt-get update; \
        if apt-cache show libssl3t64 >/dev/null 2>&1; then \
            ssl_pkg="libssl3t64"; \
        else \
            ssl_pkg="libssl3"; \
        fi; \
        apt-get install -y --no-install-recommends "${ssl_pkg}" ca-certificates; \
        rm -rf /var/lib/apt/lists/*; \
    fi

COPY --from=builder /build/bench_origin /usr/local/bin/bench_origin
COPY --from=builder /build/loadgen /usr/local/bin/loadgen
USER 65532:65532

# Debian 12 (bookworm) glibc-matched C++23 builder used exclusively by --target runtime-distroless.
# Static libstdc++/libgcc + bookworm glibc ensures 100% ABI parity with gcr.io/distroless/cc-debian12:nonroot.
FROM ${DISTROLESS_BUILDER_IMAGE} AS builder-distroless

ARG ENABLE_TLS=OFF
ARG ENABLE_H2=OFF

RUN set -eu; \
    effective_tls="${ENABLE_TLS}"; \
    if [ "${ENABLE_H2}" = "ON" ]; then effective_tls="ON"; fi; \
    extra_pkgs=""; \
    if [ "${effective_tls}" = "ON" ]; then extra_pkgs="${extra_pkgs} libssl-dev"; fi; \
    if [ "${ENABLE_H2}" = "ON" ]; then extra_pkgs="${extra_pkgs} libnghttp2-dev pkg-config"; fi; \
    apt-get update && apt-get install -y --no-install-recommends \
        cmake \
        make \
        ${extra_pkgs} \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt CMakePresets.json ./
COPY src/ src/

RUN set -eu; \
    effective_tls="${ENABLE_TLS}"; \
    if [ "${ENABLE_H2}" = "ON" ]; then effective_tls="ON"; fi; \
    cmake -S . -B /build \
        -DCMAKE_BUILD_TYPE=Release \
        -DHTTPCCACHE_BUILD_TESTS=OFF \
        -DHTTPCCACHE_BUILD_TOOLS=OFF \
        -DHTTPCCACHE_HARDENING=ON \
        -DHTTPCCACHE_ENABLE_TLS="${effective_tls}" \
        -DHTTPCCACHE_ENABLE_H2="${ENABLE_H2}" \
        -DCMAKE_INTERPROCEDURAL_OPTIMIZATION=ON \
        -DCMAKE_EXE_LINKER_FLAGS="-static-libstdc++ -static-libgcc -Wl,--disable-new-dtags -Wl,-rpath,/usr/local/lib" \
    && cmake --build /build -j"$(nproc)" --target httpccache \
    && mkdir -p /distroless-libs /distroless-root/var/cache/httpccache \
    && chown 65532:65532 /distroless-root/var/cache/httpccache \
    && chmod 0700 /distroless-root/var/cache/httpccache \
    && if [ "${effective_tls}" = "ON" ]; then \
        ldd /build/httpccache | awk '/lib(ssl|crypto|nghttp2)\.so/ { print $3 }' | while read -r lib_path; do \
            if [ -n "${lib_path}" ] && [ -f "${lib_path}" ]; then \
                cp -L "${lib_path}" "/distroless-libs/$(basename "${lib_path}")"; \
            fi; \
        done; \
    fi

# Optional zero-shell distroless production runtime image:
# - Built on gcr.io/distroless/cc-debian12:nonroot (no /bin/sh, no apt/dpkg, uid/gid 65532).
# - Default build (ENABLE_TLS=OFF, ENABLE_H2=OFF) ships zero extra shared libraries.
# - Opt-in TLS/H2 copies only matched Debian 12 libssl/libcrypto (+ libnghttp2) into /usr/local/lib.
FROM ${DISTROLESS_IMAGE} AS runtime-distroless

LABEL org.opencontainers.image.title="httpccache" \
      org.opencontainers.image.description="C++23 HTTP/1.1 & opt-in TLS 1.3/HTTP/2 caching reverse proxy for Linux (distroless)" \
      org.opencontainers.image.version="3.0.2" \
      org.opencontainers.image.licenses="Apache-2.0"

# Distroless ships only /etc/ssl/certs/ca-certificates.crt (no /usr/lib/ssl/cert.pem);
# point OpenSSL's SSL_CTX_set_default_verify_paths() directly at the system CA bundle.
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

COPY --from=builder-distroless /build/httpccache /usr/local/bin/httpccache
COPY --from=builder-distroless /distroless-libs/ /usr/local/lib/
COPY --from=builder-distroless /distroless-root/var/cache /var/cache
COPY config/httpccache.example.toml /etc/httpccache/httpccache.toml

USER 65532:65532
EXPOSE 8080
VOLUME ["/var/cache/httpccache"]

HEALTHCHECK --interval=10s --timeout=2s --retries=3 \
    CMD ["/usr/local/bin/httpccache", "--healthcheck", "127.0.0.1:8080"]

ENTRYPOINT ["/usr/local/bin/httpccache"]
CMD ["--config", "/etc/httpccache/httpccache.toml"]

# Default minimal hardened production runtime image:
# - Default build (ENABLE_TLS=OFF, ENABLE_H2=OFF) installs zero extra runtime packages.
# - Opt-in TLS/H2 installs only libssl3t64/libssl3 + ca-certificates (+ libnghttp2-14 for H2).
# - Runs strictly as unprivileged non-root uid=10001 / gid=10001 (/usr/sbin/nologin, no home dir).
# - L2 disk cache dir (/var/cache/httpccache) is mode 0700 owned by 10001:10001.
# - Recommended container runtime flags (matches docker/docker-compose.yml):
#     --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=64
FROM ${BASE_IMAGE} AS runtime

ARG ENABLE_TLS=OFF
ARG ENABLE_H2=OFF

LABEL org.opencontainers.image.title="httpccache" \
      org.opencontainers.image.description="C++23 HTTP/1.1 & opt-in TLS 1.3/HTTP/2 caching reverse proxy for Linux" \
      org.opencontainers.image.version="3.0.2" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN set -eu; \
    effective_tls="${ENABLE_TLS}"; \
    if [ "${ENABLE_H2}" = "ON" ]; then effective_tls="ON"; fi; \
    if [ "${effective_tls}" = "ON" ]; then \
        apt-get update; \
        if apt-cache show libssl3t64 >/dev/null 2>&1; then \
            ssl_pkg="libssl3t64"; \
        else \
            ssl_pkg="libssl3"; \
        fi; \
        rt_pkgs="${ssl_pkg} ca-certificates"; \
        if [ "${ENABLE_H2}" = "ON" ]; then rt_pkgs="${rt_pkgs} libnghttp2-14"; fi; \
        apt-get install -y --no-install-recommends ${rt_pkgs}; \
        rm -rf /var/lib/apt/lists/*; \
    fi; \
    groupadd --gid 10001 --system httpccache \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin httpccache \
    && mkdir -p /etc/httpccache /var/cache/httpccache \
    && chown 10001:10001 /var/cache/httpccache \
    && chmod 0700 /var/cache/httpccache

COPY --from=builder /build/httpccache /usr/local/bin/httpccache
COPY config/httpccache.example.toml /etc/httpccache/httpccache.toml

USER 10001:10001
EXPOSE 8080
# Optional admin listener (when [admin].enabled = true, default 127.0.0.1:9090 or 0.0.0.0:9090 in K8s)
# EXPOSE 9090
VOLUME ["/var/cache/httpccache"]

# Default TCP listener probe works whether [admin] is enabled or disabled.
# When [admin] is enabled (e.g. Kubernetes / orchestrators), prefer HTTP probes against
# the admin listener:
#   - Liveness:  GET /healthz  (200 while event loop is alive)
#   - Readiness: GET /readyz   (200 when ready; 503 during SIGTERM drain or total backend outage)
HEALTHCHECK --interval=10s --timeout=2s --retries=3 \
    CMD ["/usr/local/bin/httpccache", "--healthcheck", "127.0.0.1:8080"]

ENTRYPOINT ["/usr/local/bin/httpccache"]
CMD ["--config", "/etc/httpccache/httpccache.toml"]
