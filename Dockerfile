FROM rust:1.83-slim AS rust-builder
WORKDIR /build/rust
COPY rust/Cargo.toml ./
COPY rust/src ./src
RUN cargo build --release

FROM python:3.12-slim
WORKDIR /app
RUN useradd --create-home --shell /bin/bash appuser
COPY pyproject.toml setup.py MANIFEST.in LICENSE LICENSE-COMMERCIAL.md README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".[api]"
COPY --from=rust-builder /build/rust/target/release/stripe-meter-guard-rs /usr/local/bin/stripe-meter-guard-rs
USER appuser
EXPOSE 8080
CMD ["uvicorn", "stripe_meter_webhook_guard.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080"]
