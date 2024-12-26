use halo2_proofs::plonk::{Advice, Column, ConstraintSystem};
use halo2_proofs::poly::Rotation;
pub struct ModularInversionChip<F: FieldExt> {
    pub modulus: F,
}

impl<F: FieldExt> ModularInversionChip<F> {
    pub fn configure(
        cs: &mut ConstraintSystem<F>,
        x: Column<Advice>,
        out: Column<Advice>,
        modulus: F,
    ) {
        // We will need to configure a gate that calculates the modular inverse using Fermat's Little Theorem:
        // a^(p-2) % p

        let modulus_minus_two = modulus - F::from(2); // p - 2
        let modulus_minus_two_inv = modulus_minus_two.invert().unwrap(); // Ensure modulus is prime and invertible

        // Declare selectors for the modular exponentiation process
        let exponentiation_selector = cs.selector_column();

        // Define the exponentiation process (a^exponent mod modulus)
        cs.create_gate("modular exponentiation", |meta| {
            // We'll apply the exponentiation selector here.
            let selector = meta.query_selector(exponentiation_selector);

            // Get the value to be inverted
            let x_value = meta.query_advice(x, Rotation::cur());
            let out_value = meta.query_advice(out, Rotation::cur());

            // Apply Fermat's Little Theorem: a^(p-2) % p
            let x_exp = x_value.pow(modulus_minus_two);
            let out_computed = x_exp % modulus;

            // Constraint for inversion calculation
            vec![selector * (out_value - out_computed)]
        });
    }

    pub fn load_inverse(&self, region: &mut Region<'_, F>, x: F) -> F {
        // Compute the inverse of x using Fermat's Little Theorem
        x.pow(self.modulus - F::from(2))
    }
}
