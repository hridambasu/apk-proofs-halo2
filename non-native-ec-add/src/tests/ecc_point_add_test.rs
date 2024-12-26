use super::*;
use halo2_proofs::dev::MockProver;

#[test]
fn test_ecc_point_addition() {
    const LIMBS: usize = 3;

    let x1 = [1.into(), 2.into(), 3.into()];
    let y1 = [4.into(), 5.into(), 6.into()];
    let x2 = [7.into(), 8.into(), 9.into()];
    let y2 = [10.into(), 11.into(), 12.into()];
    let modulus = [0xFFFFFFFF.into(), 0xFFFFFFFF.into(), 0xFFFFFFFF.into()];

    let circuit = ECCPointAdditionCircuit {
        x1,
        y1,
        x2,
        y2,
        modulus,
    };

    let prover = MockProver::run(12, &circuit, vec![]).unwrap();
    assert!(prover.verify().is_ok());
}
