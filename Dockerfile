# Multi-stage hardened production build for httpccache (C++23, zero external deps)
# Build runtime image: docker build -t httpccache:latest .
# Build tools image:   docker build --target tools -t httpccache:tools .
#
# Production supply-chain hardening (immutable base-image digest pinning):
#   Pass a verified SHA-256 digest via BASE_IMAGE in CI/CD so builds are bit-reproducible:
#     docker build --build-arg BASE_IMAGE=debian:trixie-slim@sha256:<digest> -t httpccache:prod .
#   Inspect current upstream digests with:
#     docker buildx imagetools inspect debian:trixie-slim
ARG BASE_IMAGE=debian:trixie-slim

FROM ${BASE_IMAGE} AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        g++ \
        cmake \
        make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt CMakePresets.json ./
COPY src/ src/
COPY tools/ tools/

# HTTPCCACHE_HARDENING=ON enables Full RELRO, explicit PIE, NX stack, -fstack-protector-strong,
# -fstack-clash-protection, -D_FORTIFY_SOURCE=3, -D_GLIBCXX_ASSERTIONS, and compiler-supported
# auto-var zero-initialization / control-flow integrity flags.
RUN cmake -S . -B /build \
        -DCMAKE_BUILD_TYPE=Release \
        -DHTTPCCACHE_BUILD_TESTS=OFF \
        -DHTTPCCACHE_BUILD_TOOLS=ON \
        -DHTTPCCACHE_HARDENING=ON \
        -DCMAKE_INTERPROCEDURAL_OPTIMIZATION=ON \
    && cmake --build /build -j"$(nproc)" --target httpccache bench_origin loadgen

# Optional benchmark/loadgen tools stage (omitted from minimal runtime image; unprivileged uid=65532)
FROM ${BASE_IMAGE} AS tools

COPY --from=builder /build/bench_origin /usr/local/bin/bench_origin
COPY --from=builder /build/loadgen /usr/local/bin/loadgen
USER 65532:65532

# Minimal hardened production runtime image:
# - Ships only /usr/local/bin/httpccache (no compilers, package managers unnecessary at runtime)
# - Runs strictly as unprivileged non-root uid=10001 / gid=10001 (/usr/sbin/nologin, no home dir)
# - L2 disk cache dir (/var/cache/httpccache) is mode 0700 owned by 10001:10001
# - Recommended container runtime flags (matches docker/docker-compose.yml):
#     --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=64
FROM ${BASE_IMAGE} AS runtime

LABEL org.opencontainers.image.title="httpccache" \
      org.opencontainers.image.description="Zero-dependency C++23 HTTP/1.1 caching reverse proxy for Linux" \
      org.opencontainers.image.version="1.6.13" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN groupadd --gid 10001 --system httpccache \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin httpccache \
    && mkdir -p /etc/httpccache /var/cache/httpccache \
    && chown 10001:10001 /var/cache/httpccache \
    && chmod 0700 /var/cache/httpccache

COPY --from=builder /build/httpccache /usr/local/bin/httpccache
COPY config/httpccache.example.toml /etc/httpccache/httpccache.toml

USER 10001:10001
EXPOSE 8080
VOLUME ["/var/cache/httpccache"]

HEALTHCHECK --interval=10s --timeout=2s --retries=3 \
    CMD ["/usr/local/bin/httpccache", "--healthcheck", "127.0.0.1:8080"]

ENTRYPOINT ["/usr/local/bin/httpccache"]
CMD ["--config", "/etc/httpccache/httpccache.toml"]
