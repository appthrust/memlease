FROM rust:1.95-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock build.rs ./
COPY proto/ ./proto/
COPY src/ ./src/
RUN cargo build --release --locked --bin memleased --bin memleasectl

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /build/target/release/memleased /build/target/release/memleasectl /usr/local/bin/
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/memleased"]
