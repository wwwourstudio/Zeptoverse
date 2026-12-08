//! Checking GPU work before paying for it.
//!
//! A worker returns C claiming C = A×B (u32, wrapping: exact mod 2^32, the same arithmetic as
//! `gpu/kernels/matmul.wgsl`). Recomputing costs O(n³); Freivalds checks it in O(n²): draw a
//! random vector r, compare A(Br) with Cr. If C is wrong, D = A×B − C has a nonzero entry d, and
//! d·rⱼ hits zero for at most half of all u32 values rⱼ, so one round misses with probability
//! ≤ 1/2 and 64 rounds with ≤ 2^-64. r comes from the OS generator: the worker can't predict it.
//!
//! The ledger never sees any of this. A payment is an ordinary signed Zeptoverse transfer that
//! the requester creates only after the check passes; every proved guarantee still applies.

use rand::RngCore;

/// A row-major u32 matrix, in the `ZVM1` file format shared with `gpu/zv-gpu.js`:
/// `"ZVM1" | rows u32 LE | cols u32 LE | rows*cols u32 LE`.
#[derive(Clone, Debug, PartialEq)]
pub struct Matrix {
    pub rows: usize,
    pub cols: usize,
    pub data: Vec<u32>,
}

const MAGIC: u32 = 0x314d_565a; // "ZVM1"
/// Caps a matrix file at 256 MiB of entries, so a hostile file can't make us allocate wildly.
const MAX_ENTRIES: usize = 1 << 26;

impl Matrix {
    pub fn decode(b: &[u8]) -> Result<Matrix, String> {
        let u = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        if b.len() < 12 || u(0) != MAGIC {
            return Err("not a ZVM1 matrix".into());
        }
        let (rows, cols) = (u(4) as usize, u(8) as usize);
        let n = rows.checked_mul(cols).filter(|&n| n <= MAX_ENTRIES).ok_or("matrix too large")?;
        if rows == 0 || cols == 0 || b.len() != 12 + 4 * n {
            return Err("ZVM1 length does not match its dimensions".into());
        }
        Ok(Matrix { rows, cols, data: (0..n).map(|i| u(12 + 4 * i)).collect() })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + 4 * self.data.len());
        for x in [MAGIC, self.rows as u32, self.cols as u32].into_iter().chain(self.data.iter().copied()) {
            out.extend(x.to_le_bytes());
        }
        out
    }

    fn mul_vec(&self, v: &[u32]) -> Vec<u32> {
        self.data
            .chunks_exact(self.cols)
            .map(|row| row.iter().zip(v).fold(0u32, |s, (a, b)| s.wrapping_add(a.wrapping_mul(*b))))
            .collect()
    }

    /// Plain O(n³) product, for tests and small jobs.
    pub fn mul(&self, b: &Matrix) -> Option<Matrix> {
        if self.cols != b.rows {
            return None;
        }
        let mut c = vec![0u32; self.rows * b.cols];
        for i in 0..self.rows {
            for k in 0..self.cols {
                let a = self.data[i * self.cols + k];
                for j in 0..b.cols {
                    let x = &mut c[i * b.cols + j];
                    *x = x.wrapping_add(a.wrapping_mul(b.data[k * b.cols + j]));
                }
            }
        }
        Some(Matrix { rows: self.rows, cols: b.cols, data: c })
    }
}

/// True iff C = A×B (mod 2^32), except with probability ≤ 2^-rounds.
pub fn freivalds(a: &Matrix, b: &Matrix, c: &Matrix, rounds: u32) -> bool {
    // Zero rounds would "verify" anything: a bad setting must never mean "pay for garbage".
    // A Matrix built in code (not decoded) may also have the wrong data length; refuse it.
    let well_formed = |m: &Matrix| m.rows >= 1 && m.cols >= 1 && m.data.len() == m.rows * m.cols;
    if rounds == 0 || ![a, b, c].iter().all(|m| well_formed(m)) {
        return false;
    }
    if a.cols != b.rows || c.rows != a.rows || c.cols != b.cols {
        return false;
    }
    let mut rng = rand::rngs::OsRng;
    for _ in 0..rounds {
        let r: Vec<u32> = (0..b.cols).map(|_| rng.next_u32()).collect();
        if a.mul_vec(&b.mul_vec(&r)) != c.mul_vec(&r) {
            return false;
        }
    }
    true
}

/// The default: 64 rounds, error ≤ 2^-64.
pub fn check(a: &Matrix, b: &Matrix, c: &Matrix) -> bool {
    freivalds(a, b, c, 64)
}
