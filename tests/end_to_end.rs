//! Real key generation, proving and verification with KZG.

mod common;

use apk_halo2::{unsafe_setup, ApkCircuitConfig, ApkError, ApkProver, ApkWitness, PublicInputs};
use common::{random_points, rng};

#[test]
fn prove_and_verify() {
    let n = 3;
    let config = ApkCircuitConfig::new(n, 15);
    let params = unsafe_setup(config.k, rng(0));
    let prover = ApkProver::setup(&params, config).unwrap();
    let verifier = prover.verifier();

    // Two different statements with the same keys.
    let keys = random_points(n, 20);
    for mask in [vec![true, false, true], vec![false, true, false]] {
        let witness = ApkWitness::new(keys.clone(), mask).unwrap();
        let proof = prover.prove(&params, &witness, rng(1)).unwrap();
        assert_eq!(proof.public_inputs, witness.public_inputs());
        verifier.verify(&params, &proof.public_inputs, &proof.proof).unwrap();

        // The same proof does not verify for a different signer count...
        let wrong = PublicInputs { signer_count: proof.public_inputs.signer_count + 1, ..proof.public_inputs.clone() };
        assert!(matches!(verifier.verify(&params, &wrong, &proof.proof), Err(ApkError::VerificationFailed)));

        // ...nor once a byte of the proof is flipped.
        let mut corrupted = proof.proof.clone();
        corrupted[100] ^= 1;
        assert!(verifier.verify(&params, &proof.public_inputs, &corrupted).is_err());
    }
}

#[test]
fn mismatched_parameters_are_reported() {
    let config = ApkCircuitConfig::new(1, 15);
    let params = unsafe_setup(14, rng(2));
    assert!(matches!(ApkProver::setup(&params, config), Err(ApkError::ParamsMismatch { .. })));
}
