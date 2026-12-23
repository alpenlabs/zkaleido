# Cost of verifying a proof inside an SP1 guest

What it costs an SP1 program to verify one inner SP1 proof, for Groth16 and for the two ways to
verify a compressed (STARK) proof. Benchmark code only, not for production.

```bash
./run.sh
```

Needs the SP1 toolchain (`sp1up`). The guests are executed, not proven, on the 1.27 MB `fibonacci`
proof in `adapters/sp1/compressed-verifier/proofs`.

## Results

SP1 v6.10.0. PGU is SP1's prover gas.

| Verifier | Proofs | Cycles | PGU |
| --- | --- | --- | --- |
| Groth16, stateless ([`groth16-verify-sp1`](../../examples/groth16-verify-sp1)) | 1 | 4,777,011 | 5,080,431 |
| STARK, SP1 provided ([`compressed-verify-sp1`](../../examples/compressed-verify-sp1)) | 1 | 1,247,132 | 1,110,955 |
| STARK, SP1 provided ([`guest-sp1-provided`](guest-sp1-provided/src/main.rs)) | 1 | 1,250,753 | 1,114,202 |
| | 2 | 1,342,658 | 1,201,447 |
| STARK, stateless with precompile ([`guest-stateless-precompile`](guest-stateless-precompile/Cargo.toml)) | 1 | 81,290,376 | 78,784,523 |
| | 2 | 160,977,049 | 154,018,258 |
| STARK, stateless as is ([`guest-stateless`](guest-stateless/src/main.rs)) | 1 | 603,207,427 | 574,859,356 |
| | 2 | 1,206,028,535 | 1,148,024,347 |

- **SP1 provided** records a deferred proof that SP1's recursion checks while proving. That recursion
  work is not in these numbers, and execution alone does not check the inner proof.
- **Stateless** runs `sp1_verifier::compressed` in the guest. Both variants reject a tampered claim;
  the host asserts it.
- **With precompile** is the same guest with
  [`poseidon2-precompile.patch`](poseidon2-precompile.patch) applied to `p3-poseidon2`, so hashing
  goes through SP1's Poseidon2 precompile. The patch is only used by that guest.
