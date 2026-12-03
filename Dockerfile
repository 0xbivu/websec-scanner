FROM rust:bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target,sharing=locked \
    cargo install --locked --jobs 2 --path crates/cli --root /out \
    && mv /out/bin/* /out/app

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=builder /out/app /usr/local/bin/app
RUN install -d -m 0700 -o 65534 -g 65534 /app/data
USER 65534:65534
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/app"]
