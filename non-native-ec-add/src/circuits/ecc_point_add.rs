use super::super::chip::{non_native_field::NonNativeFieldChip, modular_inversion::ModularInversionChip};

pub struct ECCPointAdditionCircuit<F: FieldExt, const LIMBS: usize> {
    pub x1: [F; LIMBS],
    pub y1: [F; LIMBS],
    pub x2: [F; LIMBS],
    pub y2: [F; LIMBS],
    pub modulus: [F; LIMBS],
}
