use circuit::elliptic_curve_operations::EllipticCurveOperationsCircuit;
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use halo2_proofs::dev::MockProver;
use halo2curves::bn256::Fr;

fn benchmark_addition(c: &mut Criterion) {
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

    c.bench_function("Elliptic Curve Point Addition", |b| {
        b.iter(|| {
            let prover = MockProver::run(12, &circuit, vec![]).unwrap();
            prover.verify().is_ok();
        });
    });
}

criterion_group!(benches, benchmark_addition);
criterion_main!(benches);
