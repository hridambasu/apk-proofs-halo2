//! Error type.

use halo2_base::halo2_proofs::plonk;

/// Errors returned by this crate.
#[derive(Debug, thiserror::Error)]
pub enum ApkError {
    /// The key set has no keys.
    #[error("the key set is empty")]
    EmptyKeySet,

    /// The bitmask length does not match the number of keys.
    #[error("bitmask has {bits} entries but there are {keys} keys")]
    BitmaskLengthMismatch {
        /// Number of keys.
        keys: usize,
        /// Number of bitmask entries.
        bits: usize,
    },

    /// A key is the identity, off the curve, or outside the prime-order subgroup.
    #[error("key {0} is not a valid non-identity point of the BLS12-381 G1 subgroup")]
    InvalidKey(usize),

    /// The bitmask has no set bits; the aggregate would be the identity.
    #[error("at least one signer is required")]
    NoSigners,

    /// The accumulation hit an exceptional case of the addition formula.
    #[error("aggregation hits an x-coordinate collision at step {0}; the key set is degenerate")]
    DegenerateKeySet(usize),

    /// The witness or statement does not match the circuit configuration.
    #[error("expected {expected} keys, got {actual}")]
    KeyCountMismatch {
        /// Keys the circuit was built for.
        expected: usize,
        /// Keys supplied.
        actual: usize,
    },

    /// The KZG parameters do not match the circuit size.
    #[error("KZG parameters are for k = {params_k}, but the circuit uses k = {circuit_k}")]
    ParamsMismatch {
        /// `k` of the supplied parameters.
        params_k: u32,
        /// `k` of the circuit.
        circuit_k: u32,
    },

    /// The circuit configuration is invalid.
    #[error("invalid circuit configuration: {0}")]
    InvalidConfig(&'static str),

    /// Public inputs could not be decoded.
    #[error("malformed public inputs: {0}")]
    MalformedPublicInputs(&'static str),

    /// The underlying proof system returned an error.
    #[error("proof system error: {0}")]
    Plonk(#[from] plonk::Error),

    /// The proof did not verify against the given public inputs.
    #[error("proof verification failed")]
    VerificationFailed,
}
