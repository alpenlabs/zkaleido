#!/usr/bin/env bash
# Reproduces the table in README.md. Needs the SP1 toolchain (`sp1up`).
set -euo pipefail
cd "$(dirname "$0")"

crate=p3-poseidon2-0.4.3-succinct
sha256=522986377b2164c5f94f2dae88e0e0a3d169cc6239202ef4aeb4322d60feffd0
rm -rf "target/$crate" && mkdir -p target
curl -fsSL "https://static.crates.io/crates/p3-poseidon2/$crate.crate" -o "target/$crate.crate"
echo "$sha256  target/$crate.crate" | shasum -a 256 -c -
tar -xzf "target/$crate.crate" -C target
patch -p1 -d "target/$crate" <poseidon2-precompile.patch

for guest in guest-sp1-provided guest-stateless guest-stateless-precompile; do
  (cd "$guest" && cargo prove build)
done
(cd host && cargo run --release)

# Groth16 (`groth16-verify-sp1`) and one deferred proof through the existing example.
cd ../..
cargo run --release -p zkaleido-runner --no-default-features --features sp1 -- \
  --programs groth16-verify-sp1,compressed-verify-sp1
