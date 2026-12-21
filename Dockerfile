# Builds both binaries; run one image per role (see compose.yaml).
FROM docker.io/library/rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY src src
COPY web web
RUN cargo build --release --locked --bins

FROM docker.io/library/debian:stable-slim
RUN useradd --system --uid 10001 --create-home --home-dir /data domi \
 && install -d -o domi -g domi /data/chain
COPY --from=build /src/target/release/registry /src/target/release/site /usr/local/bin/
USER domi
WORKDIR /data
