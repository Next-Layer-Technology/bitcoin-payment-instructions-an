#!/bin/bash
set -eox pipefail

export RUST_BACKTRACE=1
export CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback

cargo check --verbose --color always
cargo check --release --verbose --color always
cargo test --no-default-features
cargo test --features http
# One std test syncs much of the lightning network graph, so --release is a must
# At least until https://github.com/lightningdevkit/rust-lightning/pull/3687 gets backported
export RUSTFLAGS="-C debug-assertions=on"
cargo test --features std --release
cargo doc --document-private-items --no-default-features
cargo doc --document-private-items --features http,std
exit 0
