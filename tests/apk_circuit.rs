//! MockProver tests for the full APK circuit.

mod common;

use apk_halo2::{
    aggregate_public_key, apk::bitmask::BITMASK_WORD_BITS, keyset_commitment, ApkCircuit, ApkCircuitConfig, ApkError,
    ApkWitness, PublicInputs,
};
use common::{random_points, rng};
use halo2_base::{
    gates::circuit::CircuitBuilderStage,
    halo2_proofs::{arithmetic::Field, dev::MockProver, halo2curves::bn256::Fr},
};
use rand::Rng;

const K: u32 = 17;

fn mock_verify(config: &ApkCircuitConfig, witness: &ApkWitness, instances: Vec<Fr>) -> bool {
    let circuit = ApkCircuit::build(CircuitBuilderStage::Mock, config, witness, None).unwrap();
    MockProver::run(config.k, &circuit.builder, vec![instances]).unwrap().verify().is_ok()
}

fn honest(config: &ApkCircuitConfig, witness: &ApkWitness) -> bool {
    mock_verify(config, witness, witness.public_inputs().to_instances())
}

fn random_witness(n: usize, seed: u64) -> ApkWitness {
    let keys = random_points(n, seed);
    let mut rng = rng(seed + 1);
    let mut bitmask: Vec<bool> = (0..n).map(|_| rng.gen_bool(0.7)).collect();
    bitmask[0] = true;
    ApkWitness::new(keys, bitmask).unwrap()
}

#[test]
fn honest_statements_verify() {
    for (n, seed) in [(1, 1), (3, 2), (8, 3)] {
        let witness = random_witness(n, seed);
        assert!(honest(&ApkCircuitConfig::new(n, K), &witness), "n = {n}");
    }
}

#[test]
fn edge_case_bitmasks() {
    let keys = random_points(5, 4);
    let masks = [
        vec![true; 5],
        vec![true, false, false, false, false],
        vec![false, false, false, false, true],
        vec![false, true, false, true, false],
    ];
    for mask in masks {
        let witness = ApkWitness::new(keys.clone(), mask.clone()).unwrap();
        assert!(honest(&ApkCircuitConfig::new(5, K), &witness), "mask {mask:?}");
    }
}

#[test]
fn public_inputs_match_reference_computation() {
    let witness = random_witness(6, 5);
    let public = witness.public_inputs();
    assert_eq!(public.apk, aggregate_public_key(witness.keys(), witness.bitmask()));
    assert_eq!(public.keyset_commitment, keyset_commitment(witness.keys()));
    assert_eq!(public.signer_count as usize, witness.bitmask().iter().filter(|&&b| b).count());
}

#[test]
fn every_public_input_is_bound() {
    let n = 6;
    let config = ApkCircuitConfig::new(n, K);
    let witness = random_witness(n, 6);
    let instances = witness.public_inputs().to_instances();
    assert!(mock_verify(&config, &witness, instances.clone()));
    for i in 0..instances.len() {
        let mut tampered = instances.clone();
        tampered[i] += Fr::ONE;
        assert!(!mock_verify(&config, &witness, tampered), "instance {i} is not constrained");
    }
}

#[test]
fn wrong_statements_are_rejected() {
    let n = 6;
    let config = ApkCircuitConfig::new(n, K);
    let witness = random_witness(n, 7);
    let honest_public = witness.public_inputs();

    // A different signer set (flip one bit) has a different apk and bitmask.
    let mut flipped_mask = witness.bitmask().to_vec();
    flipped_mask[1] = !flipped_mask[1];
    let other = ApkWitness::new(witness.keys().to_vec(), flipped_mask).unwrap();
    let other_public = other.public_inputs();

    // Claim the other apk with our bitmask, and our apk with the other bitmask.
    let mixed_apk = PublicInputs { apk: other_public.apk, ..honest_public.clone() };
    assert!(!mock_verify(&config, &witness, mixed_apk.to_instances()));
    let mixed_mask = PublicInputs { bitmask: other_public.bitmask.clone(), ..honest_public.clone() };
    assert!(!mock_verify(&config, &witness, mixed_mask.to_instances()));

    // A commitment to a different key set.
    let other_keys = random_points(n, 99);
    let wrong_commitment = PublicInputs { keyset_commitment: keyset_commitment(&other_keys), ..honest_public.clone() };
    assert!(!mock_verify(&config, &witness, wrong_commitment.to_instances()));

    // Inflating the signer count.
    let inflated = PublicInputs { signer_count: honest_public.signer_count + 1, ..honest_public };
    assert!(!mock_verify(&config, &witness, inflated.to_instances()));
}

#[test]
fn key_validation_is_optional() {
    let witness = random_witness(4, 8);
    let with = ApkCircuit::build(CircuitBuilderStage::Mock, &ApkCircuitConfig::new(4, K), &witness, None).unwrap();
    let without_config = ApkCircuitConfig::new(4, K).with_key_validation(false);
    let without = ApkCircuit::build(CircuitBuilderStage::Mock, &without_config, &witness, None).unwrap();
    assert!(honest(&without_config, &witness));
    let cells = |c: &ApkCircuit| c.builder.statistics().gate.total_advice_per_phase[0];
    assert!(cells(&without) < cells(&with));
}

#[test]
fn bitmask_spanning_several_words() {
    // Exercise the packing across a word boundary without paying for 249 point
    // additions twice: keys are repeated, which is fine for the circuit.
    let n = BITMASK_WORD_BITS + 2;
    let base = random_points(3, 9);
    let keys: Vec<_> = (0..n).map(|i| base[i % 3]).collect();
    let mut bitmask = vec![false; n];
    bitmask[0] = true;
    bitmask[n - 1] = true;
    let witness = ApkWitness::new(keys, bitmask).unwrap();
    let instances = witness.public_inputs().to_instances();
    assert_eq!(instances.len(), PublicInputs::num_instances(n));
    assert!(mock_verify(&ApkCircuitConfig::new(n, 21), &witness, instances));
}

#[test]
fn configuration_errors() {
    let witness = random_witness(3, 10);
    let build = |config: ApkCircuitConfig| ApkCircuit::build(CircuitBuilderStage::Mock, &config, &witness, None);
    assert!(matches!(build(ApkCircuitConfig::new(4, K)), Err(ApkError::KeyCountMismatch { .. })));
    assert!(matches!(build(ApkCircuitConfig::new(3, K).with_lookup_bits(K as usize)), Err(ApkError::InvalidConfig(_))));
    assert!(matches!(build(ApkCircuitConfig::new(3, 5)), Err(ApkError::InvalidConfig(_))));
    assert!(matches!(
        ApkCircuit::build(CircuitBuilderStage::Prover, &ApkCircuitConfig::new(3, K), &witness, None),
        Err(ApkError::InvalidConfig(_))
    ));
}
