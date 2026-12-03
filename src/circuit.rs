//! Building the APK circuit for the mock prover, key generation and proving.

use halo2_base::{
    gates::{
        circuit::{builder::BaseCircuitBuilder, BaseCircuitParams, CircuitBuilderStage},
        flex_gate::MultiPhaseThreadBreakPoints,
    },
    halo2_proofs::halo2curves::bn256::Fr,
};

use crate::{
    apk::{assign_apk, ApkWitness, PublicInputs},
    error::ApkError,
};

/// Rows reserved at the bottom of the circuit for blinding factors.
pub const MINIMUM_UNUSABLE_ROWS: usize = 20;

/// Shape of an APK circuit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApkCircuitConfig {
    /// Number of keys in the key set.
    pub num_keys: usize,
    /// The circuit has `2^k` rows.
    pub k: u32,
    /// Range checks use a lookup table of size `2^lookup_bits`.
    pub lookup_bits: usize,
    /// Whether every key is constrained to lie on the curve.
    pub validate_keys: bool,
}

impl ApkCircuitConfig {
    /// A configuration with `lookup_bits = k - 1` and on-curve key validation.
    pub fn new(num_keys: usize, k: u32) -> Self {
        Self { num_keys, k, lookup_bits: k.saturating_sub(1) as usize, validate_keys: true }
    }

    /// Sets the lookup table size.
    pub fn with_lookup_bits(mut self, lookup_bits: usize) -> Self {
        self.lookup_bits = lookup_bits;
        self
    }

    /// Enables or disables in-circuit on-curve checks of the keys.
    pub fn with_key_validation(mut self, validate_keys: bool) -> Self {
        self.validate_keys = validate_keys;
        self
    }

    /// Number of public inputs.
    pub fn num_instances(&self) -> usize {
        PublicInputs::num_instances(self.num_keys)
    }

    fn validate(&self) -> Result<(), ApkError> {
        if self.num_keys == 0 {
            return Err(ApkError::InvalidConfig("num_keys must be positive"));
        }
        if !(8..=28).contains(&self.k) {
            return Err(ApkError::InvalidConfig("k must be between 8 and 28"));
        }
        if self.lookup_bits == 0 || self.lookup_bits >= self.k as usize {
            return Err(ApkError::InvalidConfig("lookup_bits must be in [1, k)"));
        }
        Ok(())
    }
}

/// Circuit layout fixed at key generation and required to build a prover circuit.
#[derive(Clone, Debug)]
pub struct CircuitPinning {
    /// Column counts and lookup configuration.
    pub params: BaseCircuitParams,
    /// Where each virtual advice column breaks across physical columns.
    pub break_points: MultiPhaseThreadBreakPoints,
}

/// A synthesised APK circuit together with the statement it proves.
pub struct ApkCircuit {
    /// The halo2-base circuit, ready for `MockProver`, key generation or proving.
    pub builder: BaseCircuitBuilder<Fr>,
    /// The public inputs (computed off-circuit).
    pub public_inputs: PublicInputs,
}

impl ApkCircuit {
    /// Builds the circuit for `stage`.
    ///
    /// * [`CircuitBuilderStage::Mock`] and [`CircuitBuilderStage::Keygen`] compute the
    ///   layout from scratch; `pinning` is ignored.
    /// * [`CircuitBuilderStage::Prover`] requires the `pinning` produced at key generation.
    pub fn build(
        stage: CircuitBuilderStage,
        config: &ApkCircuitConfig,
        witness: &ApkWitness,
        pinning: Option<&CircuitPinning>,
    ) -> Result<Self, ApkError> {
        config.validate()?;
        if witness.num_keys() != config.num_keys {
            return Err(ApkError::KeyCountMismatch { expected: config.num_keys, actual: witness.num_keys() });
        }

        let mut builder = match stage {
            CircuitBuilderStage::Prover => {
                let pinning = pinning.ok_or(ApkError::InvalidConfig("the prover stage needs a circuit pinning"))?;
                BaseCircuitBuilder::prover(pinning.params.clone(), pinning.break_points.clone())
            }
            _ => BaseCircuitBuilder::from_stage(stage)
                .use_k(config.k as usize)
                .use_lookup_bits(config.lookup_bits)
                .use_instance_columns(1),
        };

        let range = builder.range_chip();
        let instances = assign_apk(builder.main(0), &range, witness, config.validate_keys);
        let public_inputs = witness.public_inputs();
        debug_assert_eq!(
            instances.iter().map(|cell| *cell.value()).collect::<Vec<_>>(),
            public_inputs.to_instances(),
            "in-circuit public inputs diverge from the off-circuit computation"
        );
        builder.assigned_instances = vec![instances];

        if stage != CircuitBuilderStage::Prover {
            builder.calculate_params(Some(MINIMUM_UNUSABLE_ROWS));
        }
        Ok(Self { builder, public_inputs })
    }

    /// The layout to pin for the prover (call after a keygen build).
    pub fn pinning(&self) -> CircuitPinning {
        CircuitPinning { params: self.builder.config_params.clone(), break_points: self.builder.break_points() }
    }

    /// The instance column for the mock prover or a verifier.
    pub fn instances(&self) -> Vec<Fr> {
        self.public_inputs.to_instances()
    }
}
