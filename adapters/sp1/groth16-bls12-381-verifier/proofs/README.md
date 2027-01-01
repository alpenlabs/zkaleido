# Test proofs

Copied from `crates/verifier/tests/fixtures` in
[succinctlabs/sp1#3114](https://github.com/succinctlabs/sp1/pull/3114) at commit
`1e739c8ff872b484bfe26aa6e9f091a272a36d15`. The circuit there is a development one that still
calls itself `v6.1.0`. Both files must be replaced once SP1 releases its BLS12-381 circuit.

- `fibonacci_SP1_v6.1.0-dev.proof.bin`: uncompressed gnark proof without the SP1 prefix fields.
- `sp1_groth16_vk_v6.1.0-dev.bin`: gnark-compressed verifying key.
