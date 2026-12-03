//! The aggregate-public-key (APK) relation.
//!
//! Given a committed set of BLS12-381 G1 public keys `pk₀ … pk_{n-1}` and a
//! participation bitmask `b`, the circuit proves
//!
//! ```text
//! apk = Σ bᵢ · pkᵢ,   count = Σ bᵢ,   commitment = Poseidon(n, pk₀, …, pk_{n-1})
//! ```
//!
//! The sum is accumulated from a fixed offset point `H` with no known discrete-log
//! relation to the keys, so that every addition is between distinct points and the
//! incomplete (but cheap) chord formula can be used: `acc ← H`, then for each key
//! `acc ← bᵢ ? acc + pkᵢ : acc`, and finally `apk = acc - H`.

pub mod bitmask;
pub mod commitment;

use std::sync::OnceLock;

use halo2_base::{
    gates::{RangeChip, RangeInstructions},
    halo2_proofs::halo2curves::{
        bls12_381::{G1Affine, G1},
        bn256::Fr,
        group::{Curve, Group},
        CurveAffine,
    },
    AssignedValue, Context,
};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

use crate::{
    ecc::{AssignedG1, G1Chip},
    encoding::{bls12_381_modulus, bls_fq_to_native_limbs, native_limbs_to_bls_fq},
    error::ApkError,
    field::{ForeignFieldChip, NUM_LIMBS},
};
use bitmask::{assign_bitmask, num_bitmask_words, pack_bitmask, unpack_bitmask};
use commitment::{commit_keyset_in_circuit, keyset_commitment};

/// Seed for deriving the aggregation offset point `H` (nothing up my sleeve).
const OFFSET_SEED: &[u8; 31] = b"apk-halo2/aggregation-offset/v1";

/// The fixed offset point `H` used to start the accumulation.
///
/// Derived by sampling a uniformly random G1 point (with cofactor clearing) from a
/// ChaCha20 stream seeded with `"apk-halo2/aggregation-offset/v1"`, so nobody knows its discrete
/// logarithm with respect to any validator key.
pub fn offset_point() -> G1Affine {
    static OFFSET: OnceLock<G1Affine> = OnceLock::new();
    *OFFSET.get_or_init(|| {
        let mut seed = [0u8; 32];
        seed[..OFFSET_SEED.len()].copy_from_slice(OFFSET_SEED);
        G1::random(ChaCha20Rng::from_seed(seed)).to_affine()
    })
}

/// Off-circuit aggregate of the keys selected by `bitmask` (identity if none are).
pub fn aggregate_public_key(keys: &[G1Affine], bitmask: &[bool]) -> G1Affine {
    keys.iter().zip(bitmask).filter(|(_, &bit)| bit).fold(G1::identity(), |acc, (key, _)| acc + key).to_affine()
}

/// Private input to the APK circuit: the full key set and who signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApkWitness {
    keys: Vec<G1Affine>,
    bitmask: Vec<bool>,
}

impl ApkWitness {
    /// Validates and wraps a key set and participation bitmask.
    ///
    /// Checks that every key is a non-identity point of the prime-order subgroup,
    /// that at least one key signed, and that the accumulation never hits an
    /// exceptional case of the addition formula (which only happens for key sets
    /// crafted against the offset point).
    pub fn new(keys: Vec<G1Affine>, bitmask: Vec<bool>) -> Result<Self, ApkError> {
        if keys.is_empty() {
            return Err(ApkError::EmptyKeySet);
        }
        if keys.len() != bitmask.len() {
            return Err(ApkError::BitmaskLengthMismatch { keys: keys.len(), bits: bitmask.len() });
        }
        for (i, key) in keys.iter().enumerate() {
            let valid =
                !bool::from(key.is_identity()) && bool::from(key.is_on_curve()) && bool::from(key.is_torsion_free());
            if !valid {
                return Err(ApkError::InvalidKey(i));
            }
        }
        if !bitmask.iter().any(|&b| b) {
            return Err(ApkError::NoSigners);
        }

        // Replay the in-circuit accumulation to rule out x-coordinate collisions.
        let h = offset_point();
        let mut acc = h;
        for (i, (key, &bit)) in keys.iter().zip(&bitmask).enumerate() {
            if acc.x == key.x {
                return Err(ApkError::DegenerateKeySet(i));
            }
            if bit {
                acc = (acc + *key).to_affine();
            }
        }
        if acc.x == h.x {
            return Err(ApkError::DegenerateKeySet(keys.len()));
        }
        Ok(Self { keys, bitmask })
    }

    /// A deterministic, valid witness with `num_keys` random keys and every bit set.
    ///
    /// Used for key generation, where only the circuit shape matters.
    pub fn sample(num_keys: usize) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(num_keys as u64);
        let keys = (0..num_keys).map(|_| G1::random(&mut rng).to_affine()).collect();
        Self::new(keys, vec![true; num_keys]).expect("random keys are not degenerate")
    }

    /// The validator public keys.
    pub fn keys(&self) -> &[G1Affine] {
        &self.keys
    }

    /// The participation bitmask.
    pub fn bitmask(&self) -> &[bool] {
        &self.bitmask
    }

    /// Number of keys.
    pub fn num_keys(&self) -> usize {
        self.keys.len()
    }

    /// The public inputs this witness proves (computed off-circuit).
    pub fn public_inputs(&self) -> PublicInputs {
        PublicInputs {
            keyset_commitment: keyset_commitment(&self.keys),
            signer_count: self.bitmask.iter().filter(|&&b| b).count() as u64,
            apk: aggregate_public_key(&self.keys, &self.bitmask),
            bitmask: self.bitmask.clone(),
        }
    }
}

/// Public statement of an APK proof.
///
/// Instance layout (single instance column):
///
/// | index                      | value                                         |
/// |----------------------------|-----------------------------------------------|
/// | `0`                        | Poseidon commitment to the key set            |
/// | `1`                        | number of signers                             |
/// | `2 .. 6`                   | `apk.x` as four 104-bit limbs (little-endian) |
/// | `6 .. 10`                  | `apk.y` as four 104-bit limbs (little-endian) |
/// | `10 .. 10 + ⌈n / 248⌉`     | packed participation bitmask                  |
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicInputs {
    /// Poseidon commitment to the ordered key set.
    pub keyset_commitment: Fr,
    /// Number of set bits in `bitmask`.
    pub signer_count: u64,
    /// The aggregate public key of the signers.
    pub apk: G1Affine,
    /// Participation bitmask, one entry per key.
    pub bitmask: Vec<bool>,
}

impl PublicInputs {
    /// Number of public field elements for a key set of size `num_keys`.
    pub fn num_instances(num_keys: usize) -> usize {
        2 + 2 * NUM_LIMBS + num_bitmask_words(num_keys)
    }

    /// Flattens the statement into the circuit's instance column.
    pub fn to_instances(&self) -> Vec<Fr> {
        let mut out = Vec::with_capacity(Self::num_instances(self.bitmask.len()));
        out.push(self.keyset_commitment);
        out.push(Fr::from(self.signer_count));
        out.extend(bls_fq_to_native_limbs(&self.apk.x));
        out.extend(bls_fq_to_native_limbs(&self.apk.y));
        out.extend(pack_bitmask(&self.bitmask));
        out
    }

    /// Parses an instance column for a key set of size `num_keys`.
    pub fn from_instances(instances: &[Fr], num_keys: usize) -> Result<Self, ApkError> {
        if instances.len() != Self::num_instances(num_keys) {
            return Err(ApkError::MalformedPublicInputs("wrong number of instances"));
        }
        let count = halo2_base::utils::fe_to_biguint(&instances[1]);
        let signer_count =
            u64::try_from(count).map_err(|_| ApkError::MalformedPublicInputs("signer count out of range"))?;
        let x = native_limbs_to_bls_fq(&instances[2..2 + NUM_LIMBS])
            .ok_or(ApkError::MalformedPublicInputs("apk.x is not a canonical field element"))?;
        let y = native_limbs_to_bls_fq(&instances[2 + NUM_LIMBS..2 + 2 * NUM_LIMBS])
            .ok_or(ApkError::MalformedPublicInputs("apk.y is not a canonical field element"))?;
        let apk: G1Affine =
            Option::from(G1Affine::from_xy(x, y)).ok_or(ApkError::MalformedPublicInputs("apk is not on the curve"))?;
        let bitmask = unpack_bitmask(&instances[2 + 2 * NUM_LIMBS..], num_keys)
            .ok_or(ApkError::MalformedPublicInputs("invalid bitmask encoding"))?;
        if bitmask.iter().filter(|&&b| b).count() as u64 != signer_count {
            return Err(ApkError::MalformedPublicInputs("signer count does not match bitmask"));
        }
        Ok(Self { keyset_commitment: instances[0], signer_count, apk, bitmask })
    }
}

/// Assigns the APK relation in `ctx` and returns the public instances, in the
/// order documented on [`PublicInputs`].
///
/// When `validate_keys` is set, every key is also constrained to lie on the curve.
/// This is defence in depth: the key set is already bound by the public commitment,
/// which the verifier is expected to have computed from validated keys.
pub fn assign_apk(
    ctx: &mut Context<Fr>,
    range: &RangeChip<Fr>,
    witness: &ApkWitness,
    validate_keys: bool,
) -> Vec<AssignedValue<Fr>> {
    let gate = range.gate();
    let field = ForeignFieldChip::new(range, bls12_381_modulus());
    let g1 = G1Chip::new(&field);

    let keys: Vec<AssignedG1> = witness.keys.iter().map(|key| g1.load_witness(ctx, key)).collect();
    if validate_keys {
        for key in &keys {
            g1.assert_on_curve(ctx, key);
        }
    }
    let commitment = commit_keyset_in_circuit(ctx, gate, &keys);
    let (bits, words, count) = assign_bitmask(ctx, gate, &witness.bitmask);

    let offset = offset_point();
    let mut acc = g1.load_constant(ctx, &offset);
    for (key, bit) in keys.iter().zip(bits) {
        let sum = g1.add_unequal(ctx, &acc, key);
        acc = g1.select(ctx, &sum, &acc, bit);
    }
    let neg_offset = g1.load_constant(ctx, &-offset);
    let apk = g1.add_unequal(ctx, &acc, &neg_offset);
    g1.assert_canonical(ctx, &apk);

    let mut instances = vec![commitment, count];
    instances.extend(apk.x.limbs());
    instances.extend(apk.y.limbs());
    instances.extend(words);
    instances
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_base::halo2_proofs::halo2curves::group::GroupEncoding;

    #[test]
    fn offset_point_is_pinned() {
        // Changing the offset point changes every verifying key; pin it.
        let h = offset_point();
        assert!(bool::from(h.is_torsion_free()));
        let encoded: Vec<u8> = h.to_bytes().as_ref().to_vec();
        assert_eq!(hex(&encoded), OFFSET_COMPRESSED_HEX);
    }

    /// `GroupEncoding` (compressed, little-endian) bytes of the offset point.
    const OFFSET_COMPRESSED_HEX: &str =
        "d6e756bd632812ff9d0777d152ec0e48d7941cae45ed8ab4937bf9deb07c555408762ac80ec74efa5498ada88a099682";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn public_inputs_round_trip() {
        for n in [1usize, 5, 250] {
            let witness = ApkWitness::sample(n);
            let public = witness.public_inputs();
            let instances = public.to_instances();
            assert_eq!(instances.len(), PublicInputs::num_instances(n));
            assert_eq!(PublicInputs::from_instances(&instances, n).unwrap(), public);
        }
    }

    #[test]
    fn witness_validation() {
        let sample = ApkWitness::sample(3);
        let keys = sample.keys().to_vec();
        assert!(matches!(ApkWitness::new(vec![], vec![]), Err(ApkError::EmptyKeySet)));
        assert!(matches!(ApkWitness::new(keys.clone(), vec![true]), Err(ApkError::BitmaskLengthMismatch { .. })));
        assert!(matches!(ApkWitness::new(keys.clone(), vec![false; 3]), Err(ApkError::NoSigners)));

        let mut with_identity = keys.clone();
        with_identity[1] = G1Affine::identity();
        assert!(matches!(ApkWitness::new(with_identity, vec![true; 3]), Err(ApkError::InvalidKey(1))));

        // A key equal to the offset point collides with the initial accumulator.
        let mut colliding = keys;
        colliding[0] = offset_point();
        assert!(matches!(ApkWitness::new(colliding, vec![true; 3]), Err(ApkError::DegenerateKeySet(0))));
    }
}
