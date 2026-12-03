//! # apk-halo2
//!
//! Halo2 circuits that prove the **aggregate public key** (APK) of a subset of a
//! committed BLS12-381 validator set.
//!
//! BLS light clients (Ethereum sync committees, Polkadot BEEFY, bridges) verify a
//! single aggregate signature against `apk = Σ bᵢ · pkᵢ`, where `b` is the
//! participation bitmask. Recomputing that sum on-chain costs one G1 addition per
//! validator. This crate moves it into a SNARK over BN254, so a verifier only needs
//! the Poseidon commitment to the key set, the bitmask and the claimed `apk`.
//!
//! ## Layers
//!
//! * [`field`]: BLS12-381 base-field arithmetic emulated over BN254 with 104-bit
//!   limbs and exact integer carry checks.
//! * [`ecc`]: G1 point addition and on-curve checks built on [`field`].
//! * [`apk`]: the APK relation, key-set commitment and bitmask packing.
//! * [`circuit`] and [`prover`]: building the circuit, key generation, proving and
//!   verification with KZG.
//!
//! ## Example
//!
//! ```no_run
//! use apk_halo2::{ApkCircuitConfig, ApkProver, ApkWitness, unsafe_setup};
//! use rand::rngs::OsRng;
//!
//! # fn main() -> Result<(), apk_halo2::ApkError> {
//! # let (keys, bitmask) = (vec![], vec![]);
//! let witness = ApkWitness::new(keys, bitmask)?;
//! let config = ApkCircuitConfig::new(witness.num_keys(), 17);
//!
//! let params = unsafe_setup(config.k, OsRng); // use a ceremony transcript in production
//! let prover = ApkProver::setup(&params, config)?;
//! let proof = prover.prove(&params, &witness, OsRng)?;
//!
//! prover.verifier().verify(&params, &proof.public_inputs, &proof.proof)?;
//! # Ok(())
//! # }
//! ```

#![deny(missing_docs)]
#![deny(unsafe_code)]

pub mod apk;
pub mod circuit;
pub mod ecc;
pub mod encoding;
pub mod error;
pub mod field;
pub mod prover;

pub use apk::{aggregate_public_key, commitment::keyset_commitment, offset_point, ApkWitness, PublicInputs};
pub use circuit::{ApkCircuit, ApkCircuitConfig, CircuitPinning};
pub use error::ApkError;
pub use prover::{unsafe_setup, ApkProof, ApkProver, ApkVerifier};

/// Re-exports of the curve and field types used in the public API.
pub mod curves {
    pub use halo2_base::halo2_proofs::halo2curves::{
        bls12_381::{Fq as BlsFq, Fr as BlsFr, G1Affine as BlsG1Affine, G1 as BlsG1},
        bn256::{Bn256, Fr},
    };
}
