//! # zkaleido-sp1-groth16-bls12-381-verifier
//!
//! Verification of SP1 Groth16 proofs wrapped over BLS12-381. Proofs wrapped over BN254 are
//! handled by `zkaleido-sp1-groth16-verifier`.
//!
//! [`SP1Groth16Bls12381Verifier::load`] parses the gnark verifying key once and folds the
//! program's verifying key hash into it; each [`SP1Groth16Bls12381Verifier::verify`] call then
//! only handles the inputs that change between proofs.
//!
//! # Point validation
//!
//! Unlike BN254, the G1 group of BLS12-381 has a cofactor, so a point on the curve is not
//! necessarily in the prime-order subgroup. Every point this crate decodes, in a proof or in a
//! verifying key, is checked to be on the curve, in the subgroup and not the identity.
//!
//! # Supported targets
//!
//! Native targets and SP1 guests. The curve library calls SP1's precompiles on every zkVM
//! target, so the crate does not link in a RISC Zero guest.

#[cfg(all(test, not(feature = "serde")))]
use bincode as _;
#[cfg(all(test, not(feature = "serde")))]
use serde_json as _;

#[cfg(feature = "borsh")]
mod borsh;
mod error;
mod hashes;
mod proof;
#[cfg(feature = "serde")]
mod serde;
mod types;
mod verification;
mod verifier;

#[cfg(test)]
mod test_utils;

pub use error::Sp1Groth16Bls12381Error;
pub use proof::Sp1Groth16Bls12381Proof;
pub use types::proof::Groth16Bls12381Proof;
pub use verifier::SP1Groth16Bls12381Verifier;
