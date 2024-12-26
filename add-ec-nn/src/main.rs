use halo2_proofs::dev::MockProver;
use halo2curves::bn256::Fr;
pub mod circuit;
use circuit::elliptic_curve_operations::EllipticCurveOperationsCircuit;
//use circuit::modular_inversion_chip::ModularInversionChip;

fn main() {
    let circuit = EllipticCurveOperationsCircuit::<Fr> {
        x1: [Fr::from(1), Fr::from(2), Fr::from(3)],
        y1: [Fr::from(4), Fr::from(5), Fr::from(6)],
        x2: [Fr::from(7), Fr::from(8), Fr::from(9)],
        y2: [Fr::from(10), Fr::from(11), Fr::from(12)],
        modulus: [
            Fr::from(0xFFFFFFFF),
            Fr::from(0xFFFFFFFF),
            Fr::from(0xFFFFFFFF),
        ],
    };

    let prover = MockProver::run(12, &circuit, vec![]).unwrap();
    assert!(prover.verify().is_ok());
}
