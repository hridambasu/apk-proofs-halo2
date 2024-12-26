use halo2_proofs::{
    arithmetic::FieldExt,
    circuit::{Chip, Layouter, Region},
    plonk::{Advice, Column, ConstraintSystem, Error},
};

pub struct NonNativeFieldChip<F: FieldExt, const LIMBS: usize> {
    pub lhs: [Column<Advice>; LIMBS],
    pub rhs: [Column<Advice>; LIMBS],
    pub modulus: [Column<Advice>; LIMBS],
    pub result: [Column<Advice>; LIMBS],
}

impl<F: FieldExt, const LIMBS: usize> NonNativeFieldChip<F, LIMBS> {
    pub fn configure(meta: &mut ConstraintSystem<F>) -> Self {
        let lhs = [(); LIMBS].map(|_| meta.advice_column());
        let rhs = [(); LIMBS].map(|_| meta.advice_column());
        let modulus = [(); LIMBS].map(|_| meta.advice_column());
        let result = [(); LIMBS].map(|_| meta.advice_column());

        for col in lhs.iter().chain(rhs.iter()).chain(modulus.iter()).chain(result.iter()) {
            meta.enable_equality(*col);
        }

        meta.create_gate("Non-native addition modulo field", |meta| {
            let lhs = meta.query_advice(lhs[0], Rotation::cur());
            let rhs = meta.query_advice(rhs[0], Rotation::cur());
            let modulus = meta.query_advice(modulus[0], Rotation::cur());
            let result = meta.query_advice(result[0], Rotation::cur());

            vec![lhs + rhs - result - modulus.clone() * (result / modulus)]
        });

        Self {
            lhs,
            rhs,
            modulus,
            result,
        }
    }

    pub fn assign(
        &self,
        region: &mut Region<F>,
        lhs: &[F; LIMBS],
        rhs: &[F; LIMBS],
        modulus: &[F; LIMBS],
    ) -> Result<[F; LIMBS], Error> {
        let mut result = [F::zero(); LIMBS];
        for i in 0..LIMBS {
            result[i] = (lhs[i] + rhs[i]) % modulus[i];
            region.assign_advice(|| "lhs limb", self.lhs[i], i, || Ok(lhs[i]))?;
            region.assign_advice(|| "rhs limb", self.rhs[i], i, || Ok(rhs[i]))?;
            region.assign_advice(|| "modulus limb", self.modulus[i], i, || Ok(modulus[i]))?;
            region.assign_advice(|| "result limb", self.result[i], i, || Ok(result[i]))?;
        }
        Ok(result)
    }
}
