//! Key generation, proving and verification with KZG (SHPLONK) over BN254.

use halo2_base::{
    gates::circuit::CircuitBuilderStage,
    halo2_proofs::{
        halo2curves::bn256::{Bn256, Fr, G1Affine},
        plonk::{create_proof, keygen_pk, keygen_vk, verify_proof, ProvingKey, VerifyingKey},
        poly::{
            commitment::{Params, ParamsProver},
            kzg::{
                commitment::{KZGCommitmentScheme, ParamsKZG},
                multiopen::{ProverSHPLONK, VerifierSHPLONK},
                strategy::SingleStrategy,
            },
        },
        transcript::{Blake2bRead, Blake2bWrite, Challenge255, TranscriptReadBuffer, TranscriptWriterBuffer},
    },
};
use rand_core::RngCore;

use crate::{
    apk::{ApkWitness, PublicInputs},
    circuit::{ApkCircuit, ApkCircuitConfig, CircuitPinning},
    error::ApkError,
};

/// Generates KZG parameters for circuits of size `2^k` from local randomness.
///
/// **For testing only**: whoever runs this knows the toxic waste. Production
/// deployments must load parameters from a trusted setup ceremony.
pub fn unsafe_setup(k: u32, rng: impl RngCore) -> ParamsKZG<Bn256> {
    ParamsKZG::<Bn256>::setup(k, rng)
}

/// A proof together with the statement it proves.
#[derive(Clone, Debug)]
pub struct ApkProof {
    /// Serialized SHPLONK proof.
    pub proof: Vec<u8>,
    /// The public statement.
    pub public_inputs: PublicInputs,
}

/// Proving key and pinned layout for one circuit configuration.
pub struct ApkProver {
    config: ApkCircuitConfig,
    pk: ProvingKey<G1Affine>,
    pinning: CircuitPinning,
}

impl ApkProver {
    /// Runs key generation for `config`.
    ///
    /// The keys only depend on the circuit shape, so a deterministic sample
    /// witness is used.
    pub fn setup(params: &ParamsKZG<Bn256>, config: ApkCircuitConfig) -> Result<Self, ApkError> {
        check_params(params, &config)?;
        let witness = ApkWitness::sample(config.num_keys);
        let circuit = ApkCircuit::build(CircuitBuilderStage::Keygen, &config, &witness, None)?;
        let vk = keygen_vk(params, &circuit.builder)?;
        let pk = keygen_pk(params, vk, &circuit.builder)?;
        let pinning = circuit.pinning();
        Ok(Self { config, pk, pinning })
    }

    /// Proves the APK statement for `witness`.
    pub fn prove(
        &self,
        params: &ParamsKZG<Bn256>,
        witness: &ApkWitness,
        rng: impl RngCore,
    ) -> Result<ApkProof, ApkError> {
        check_params(params, &self.config)?;
        let circuit = ApkCircuit::build(CircuitBuilderStage::Prover, &self.config, witness, Some(&self.pinning))?;
        let instances = circuit.instances();
        let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(vec![]);
        create_proof::<KZGCommitmentScheme<Bn256>, ProverSHPLONK<'_, Bn256>, Challenge255<_>, _, _, _>(
            params,
            &self.pk,
            &[circuit.builder],
            &[&[&instances]],
            rng,
            &mut transcript,
        )?;
        Ok(ApkProof { proof: transcript.finalize(), public_inputs: circuit.public_inputs })
    }

    /// The verifier for this circuit.
    pub fn verifier(&self) -> ApkVerifier {
        ApkVerifier { num_keys: self.config.num_keys, k: self.config.k, vk: self.pk.get_vk().clone() }
    }

    /// The circuit configuration.
    pub fn config(&self) -> &ApkCircuitConfig {
        &self.config
    }

    /// The layout pinned at key generation.
    pub fn pinning(&self) -> &CircuitPinning {
        &self.pinning
    }

    /// The proving key.
    pub fn proving_key(&self) -> &ProvingKey<G1Affine> {
        &self.pk
    }
}

/// Verifying key for one circuit configuration.
#[derive(Clone, Debug)]
pub struct ApkVerifier {
    num_keys: usize,
    k: u32,
    vk: VerifyingKey<G1Affine>,
}

impl ApkVerifier {
    /// Verifies `proof` for the statement `public_inputs`.
    pub fn verify(
        &self,
        params: &ParamsKZG<Bn256>,
        public_inputs: &PublicInputs,
        proof: &[u8],
    ) -> Result<(), ApkError> {
        if params.k() != self.k {
            return Err(ApkError::ParamsMismatch { params_k: params.k(), circuit_k: self.k });
        }
        if public_inputs.bitmask.len() != self.num_keys {
            return Err(ApkError::KeyCountMismatch { expected: self.num_keys, actual: public_inputs.bitmask.len() });
        }
        self.verify_instances(params, &public_inputs.to_instances(), proof)
    }

    /// Verifies `proof` against a raw instance column.
    pub fn verify_instances(&self, params: &ParamsKZG<Bn256>, instances: &[Fr], proof: &[u8]) -> Result<(), ApkError> {
        if instances.len() != PublicInputs::num_instances(self.num_keys) {
            return Err(ApkError::MalformedPublicInputs("wrong number of instances"));
        }
        let mut transcript = Blake2bRead::<_, G1Affine, Challenge255<_>>::init(proof);
        verify_proof::<KZGCommitmentScheme<Bn256>, VerifierSHPLONK<'_, Bn256>, Challenge255<G1Affine>, _, _>(
            params.verifier_params(),
            &self.vk,
            SingleStrategy::new(params),
            &[&[instances]],
            &mut transcript,
        )
        .map_err(|_| ApkError::VerificationFailed)
    }

    /// The verifying key.
    pub fn verifying_key(&self) -> &VerifyingKey<G1Affine> {
        &self.vk
    }

    /// Number of keys the circuit was built for.
    pub fn num_keys(&self) -> usize {
        self.num_keys
    }
}

fn check_params(params: &ParamsKZG<Bn256>, config: &ApkCircuitConfig) -> Result<(), ApkError> {
    if params.k() != config.k {
        return Err(ApkError::ParamsMismatch { params_k: params.k(), circuit_k: config.k });
    }
    Ok(())
}
