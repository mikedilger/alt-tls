#!/bin/bash
# Run every check: std and no_std tests, lints, and a real no_std build for a bare-metal
# target. A test run on a host with an OS cannot notice a dependency that quietly pulls in
# `std`; only the bare-metal build can. CI can run this script as is.

set -euo pipefail
cd "$(dirname "$0")"

# A bare-metal target with the atomics `Arc` needs and no operating system
NO_STD_TARGET=thumbv7em-none-eabihf

step() { echo; echo "==> $*"; }

step "format"
cargo fmt --check

step "std: test"
cargo test

step "std: clippy"
cargo clippy --all-targets -- -D warnings

step "no_std API: test (on the host)"
cargo test --no-default-features

step "no_std API: clippy"
cargo clippy --no-default-features --lib -- -D warnings

step "no_std consumer tests"
cargo test --manifest-path tests/no_std/Cargo.toml

step "no_std consumer tests: entropy failures"
if [ "$(uname -s)" = "Linux" ]; then
    # The test-only getrandom backend reads /dev/urandom and can be made to fail. Its own
    # target directory keeps these RUSTFLAGS from forcing rebuilds of the other steps.
    RUSTFLAGS='--cfg getrandom_backend="custom"' \
    CARGO_TARGET_DIR=tests/no_std/target/custom-entropy \
        cargo test --manifest-path tests/no_std/Cargo.toml --features custom-entropy-test
else
    echo "skipped: the test-only entropy backend needs Linux"
fi

step "no_std: build for $NO_STD_TARGET"
rustup target add "$NO_STD_TARGET"
# A bare-metal target has no OS random source. The application must provide one through
# getrandom's custom backend; for a build check, selecting the backend is enough.
RUSTFLAGS='--cfg getrandom_backend="custom"' \
    cargo build --lib --no-default-features --target "$NO_STD_TARGET"

step "all checks passed"
