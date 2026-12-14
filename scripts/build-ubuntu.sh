#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "[1/2] Running unit tests..."
cargo test

echo "[2/2] Building release binary (optimized for minimal size & RAM)..."
cargo build --release

ls -lh target/release/chmlfrp-lite
echo "Build complete: target/release/chmlfrp-lite"
