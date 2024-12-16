use bls12_381::Scalar;

/// BLS12-381 curve parameters (y² = x³ + ax + b)
pub const BLS12_381_A: Scalar = Scalar::zero(); // Coefficient `a` of the curve
pub const BLS12_381_B: Scalar = Scalar::from(4); // Coefficient `b` of the curve
