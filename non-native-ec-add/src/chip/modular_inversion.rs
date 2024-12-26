use halo2_proofs::{
    arithmetic::FieldExt,
    circuit::{Chip, Layouter, Region},
    plonk::{Advice, Column, ConstraintSystem, Error},
};
use super::non_native_field::NonNativeFieldChip;

pub struct ModularInversionChip<F: FieldExt, const LIMBS: usize> {
    pub value: [Column<Advice>; LIMBS],
    pub modulus: [Column<Advice>; LIMBS],
    pub inverse: [Column<Advice>; LIMBS],
    pub non_native_chip: NonNativeFieldChip<F, LIMBS>,
}

impl<F: FieldExt, const LIMBS: usize> ModularInversionChip<F, LIMBS> {
    pub fn configure(meta: &mut ConstraintSystem<F>) -> Self {
        let value = [(); LIMBS].map(|_| meta.advice_column());
        let modulus = [(); LIMBS].map(|_| meta.advice_column());
        let inverse = [(); LIMBS].map(|_| meta.advice_column());

        for col in value.iter().chain(modulus.iter()).chain(inverse.iter()) {
            meta.enable_equality(*col);
        }

        let non_native_chip = NonNativeFieldChip::configure(meta);

        meta.create_gate("Modular inversion constraint", |meta| {
            let value = meta.query_advice(value[0], Rotation::cur());
            let inverse = meta.query_advice(inverse[0], Rotation::cur());
            let modulus = meta.query_advice(modulus[0], Rotation::cur());

            vec![value * inverse - 1u64 - modulus.clone() * (1u64 / modulus)]
        });

        Self {
            value,
            modulus,
            inverse,
            non_native_chip,
        }
    }

    pub fn assign(
        &self,
        region: &mut Region<F>,
        value: &[F; LIMBS],
        modulus: &[F; LIMBS],
    ) -> Result<[F; LIMBS], Error> {
        let mut inverse = [F::zero(); LIMBS];
        for i in 0..LIMBS {
            inverse[i] = value[i].invert().unwrap();
            region.assign_advice(|| "value limb", self.value[i], i, || Ok(value[i]))?;
            region.assign_advice(|| "modulus limb", self.modulus[i], i, || Ok(modulus[i]))?;
            region.assign_advice(|| "inverse limb", self.inverse[i], i, || Ok(inverse[i]))?;
        }
        Ok(inverse)
    }
}
