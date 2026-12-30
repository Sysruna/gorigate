# SPDX-License-Identifier: Apache-2.0
FROM rust:1.100-slim AS builder
WORKDIR /build
COPY Cargo.toml ./
COPY crates ./crates
COPY src ./src
COPY tests ./tests
COPY llms.txt ./
RUN cargo build --release --bin gorigate

FROM debian:bookworm-slim
RUN useradd --create-home --uid 1000 gorigate
WORKDIR /app
COPY --from=builder /build/target/release/gorigate /usr/local/bin/gorigate
USER gorigate
ENV GORIGATE_HOST=0.0.0.0 \
    GORIGATE_PORT=8800 \
    GORIGATE_AUTONOMY=L0
EXPOSE 8800
ENTRYPOINT ["/usr/local/bin/gorigate"]
