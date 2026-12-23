//! Executes each guest on the fixture compressed proof and prints its cycles and gas (PGU).

use std::{fs, path::Path};

use anyhow::{Result, bail, ensure};
use sp1_sdk::{Elf, Prover, ProverClient, SP1Proof, SP1Stdin, SP1VerifyingKey};
use zkaleido::ProofReceiptWithMetadata;

const GUESTS: [&str; 3] = [
    "guest-sp1-provided",
    "guest-stateless-precompile",
    "guest-stateless",
];

#[tokio::main]
async fn main() -> Result<()> {
    let bench_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let fixtures = bench_dir.join("../../adapters/sp1/compressed-verifier/proofs");
    let vk_digest = fs::read(fixtures.join("fibonacci_SP1_v6.1.0.vk_digest.bin"))?;
    let vk: SP1VerifyingKey =
        bincode::deserialize(&fs::read(fixtures.join("fibonacci_SP1_v6.1.0.vk.bin"))?)?;
    let receipt =
        ProofReceiptWithMetadata::load(fixtures.join("fibonacci_SP1_v6.1.0.compressed.proof.bin"))?;
    let proof = receipt.receipt().proof().as_bytes().to_vec();
    let public_values = receipt.receipt().public_values().as_bytes().to_vec();
    let SP1Proof::Compressed(recursion_proof) = bincode::deserialize(&proof)? else {
        bail!("fixture is not a compressed proof");
    };
    let mut tampered = public_values.clone();
    tampered[0] ^= 1;

    println!("| guest | proofs | cycles | PGU |");
    println!("| --- | --- | --- | --- |");
    let client = ProverClient::builder().cpu().build().await;
    for guest in GUESTS {
        let elf: Elf = fs::read(bench_dir.join(format!(
            "{guest}/target/elf-compilation/riscv64im-succinct-zkvm-elf/release/{guest}"
        )))?
        .into();
        let deferred = guest == "guest-sp1-provided";
        let stdin = |num_proofs: u32, claim: &[u8]| {
            let mut stdin = SP1Stdin::new();
            stdin.write(&num_proofs);
            for _ in 0..num_proofs {
                stdin.write_slice(&vk_digest);
                stdin.write_slice(claim);
                if deferred {
                    stdin.write_proof((*recursion_proof).clone(), vk.vk.clone());
                } else {
                    stdin.write_slice(&proof);
                }
            }
            stdin
        };

        for num_proofs in [1, 2] {
            let (_, report) = client
                .execute(elf.clone(), stdin(num_proofs, &public_values))
                .calculate_gas(true)
                .await?;
            ensure!(report.exit_code == 0, "{guest} rejected the valid proof");
            println!(
                "| {guest} | {num_proofs} | {} | {} |",
                report.total_instruction_count(),
                report.gas().unwrap_or_default()
            );
        }

        // Execution does not check deferred proofs, only proving does.
        if !deferred {
            let (_, report) = client.execute(elf, stdin(1, &tampered)).await?;
            ensure!(report.exit_code != 0, "{guest} accepted a tampered claim");
            eprintln!("{guest}: tampered claim rejected");
        }
    }
    Ok(())
}
