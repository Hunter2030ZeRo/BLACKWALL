FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
COPY crates/ crates/
ARG BLACKWALL_FEATURES=""
RUN cargo build --release --locked --bin blackwall --features "$BLACKWALL_FEATURES"

FROM ubuntu:24.04
COPY --from=builder /build/target/release/blackwall /usr/local/bin/blackwall
RUN install -d -m 0700 -o 65532 -g 65532 /run/blackwall
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/blackwall"]
CMD ["serve", "/etc/blackwall/config.json", "/run/blackwall/control.sock"]
