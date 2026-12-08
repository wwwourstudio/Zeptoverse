//! GPU-job verification: Rust agrees with the JavaScript/WGSL side bit for bit, accepts honest
//! work and rejects every tampered result.
use zeptoverse::gpujob::{check, freivalds, Matrix};

fn load(name: &str) -> Matrix {
    Matrix::decode(&std::fs::read(format!("tests/gpu-vectors/{name}.zvm")).unwrap()).unwrap()
}

#[test]
fn rust_and_javascript_compute_the_same_bits() {
    let (a, b, c) = (load("a"), load("b"), load("c"));
    assert_eq!(a.mul(&b).unwrap(), c, "Rust's u32 matmul differs from the JS/WGSL one");
}

#[test]
fn honest_result_passes_and_every_tampered_one_fails() {
    let (a, b) = (load("a"), load("b"));
    assert!(check(&a, &b, &load("c")));
    for bad in ["c-flip-bit", "c-plus-2pow31", "c-zeros"] {
        assert!(!check(&a, &b, &load(bad)), "{bad} was accepted");
    }
}

#[test]
fn single_errors_anywhere_are_caught_including_the_hardest_one() {
    let (a, b, c) = (load("a"), load("b"), load("c"));
    // An error of 2^31 is the hardest for Freivalds over mod 2^32: each round catches it with
    // probability exactly 1/2. 64 rounds must still catch it every time.
    for i in (0..c.data.len()).step_by(11) {
        for delta in [1u32, 1 << 31, 1 << 16, u32::MAX] {
            let mut bad = c.clone();
            bad.data[i] = bad.data[i].wrapping_add(delta);
            assert!(!check(&a, &b, &bad), "missed delta {delta} at {i}");
        }
    }
    // And with only one round, a 2^31 error slips through about half the time: the bound is real.
    let mut bad = c.clone();
    bad.data[0] = bad.data[0].wrapping_add(1 << 31);
    let missed = (0..2000).filter(|_| freivalds(&a, &b, &bad, 1)).count();
    assert!((800..1200).contains(&missed), "one-round miss rate {missed}/2000 should be near 1/2");
}

#[test]
fn shapes_and_files_are_checked() {
    let (a, b, c) = (load("a"), load("b"), load("c"));
    assert!(!check(&b, &a, &c)); // wrong order
    let bytes = c.encode();
    assert_eq!(Matrix::decode(&bytes).unwrap(), c);
    assert!(Matrix::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut huge = bytes.clone();
    huge[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    huge[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(Matrix::decode(&huge).is_err()); // a hostile header can't force a huge allocation
}

#[test]
fn audit_zero_rounds_and_malformed_matrices_are_refused() {
    let (a, b) = (load("a"), load("b"));
    let junk = Matrix { rows: a.rows, cols: b.cols, data: vec![9; a.rows * b.cols] };
    assert!(!freivalds(&a, &b, &junk, 0));
    let short = Matrix { rows: a.rows, cols: b.cols, data: vec![0; 3] };
    assert!(!freivalds(&a, &b, &short, 64));
}
