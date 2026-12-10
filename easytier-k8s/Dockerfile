# Stage 1: Minimal Alpine runtime base
FROM alpine:3.21 AS runtime-base
LABEL org.opencontainers.image.source="https://github.com/socoldkiller/EasyTier"
LABEL org.opencontainers.image.description="Minimal EasyTier Kubernetes Operator"
RUN apk add --no-cache ca-certificates tzdata tini iptables ip6tables nftables

# Stage 2 (CI target): Package prebuilt static musl binaries from native GitHub Actions runners
FROM runtime-base AS runtime-prebuilt
ARG TARGETARCH
COPY --chmod=755 docker_dist/${TARGETARCH}/easytier-cli /usr/local/bin/easytier-cli
COPY --chmod=755 docker_dist/${TARGETARCH}/easytier-operator /usr/local/bin/easytier-operator
EXPOSE 9002/tcp
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["easytier-operator", "run"]

# Stage 3 (Standalone local build): Compile static musl binaries from source
FROM ubuntu:24.04 AS source-builder
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git build-essential mold musl-tools clang pkg-config unzip \
    && rm -rf /var/lib/apt/lists/*
RUN PROTOC_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "aarch_64" || echo "x86_64") \
    && curl -fsSL "https://github.com/protocolbuffers/protobuf/releases/download/v35.1/protoc-35.1-linux-${PROTOC_ARCH}.zip" -o /tmp/protoc.zip \
    && unzip -q /tmp/protoc.zip -d /usr/local bin/protoc 'include/*' \
    && chmod +x /usr/local/bin/protoc \
    && rm -f /tmp/protoc.zip
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH
WORKDIR /src
COPY rust-toolchain.toml ./
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --default-toolchain none \
    && MUSL_TARGET=$([ "$TARGETARCH" = "arm64" ] && echo "aarch64-unknown-linux-musl" || echo "x86_64-unknown-linux-musl") \
    && rustup toolchain install \
    && rustup target add "$MUSL_TARGET"
COPY . .
RUN MUSL_TARGET=$([ "$TARGETARCH" = "arm64" ] && echo "aarch64-unknown-linux-musl" || echo "x86_64-unknown-linux-musl") \
    && cargo build --locked --release --target "$MUSL_TARGET" \
       -p easytier --bin easytier-cli \
       -p easytier-k8s --bin easytier-operator \
    && mkdir -p /out \
    && cp "target/${MUSL_TARGET}/release/easytier-cli" /out/easytier-cli \
    && cp "target/${MUSL_TARGET}/release/easytier-operator" /out/easytier-operator

# Stage 4 (Default target for standalone `docker build -f easytier-k8s/Dockerfile .`)
FROM runtime-base AS runtime
COPY --from=source-builder --chmod=755 /out/easytier-cli /usr/local/bin/easytier-cli
COPY --from=source-builder --chmod=755 /out/easytier-operator /usr/local/bin/easytier-operator
EXPOSE 9002/tcp
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["easytier-operator", "run"]
