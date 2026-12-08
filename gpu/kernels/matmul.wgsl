// C = A × B over 32-bit unsigned integers, wrapping (exact arithmetic modulo 2^32).
// Integer maths gives the same bits on every GPU, so a result can be checked exactly.
// A is M×K, B is K×N, C is M×N, row-major. One dispatch computes rows [row0, row0 + bandRows).

struct Dims { M: u32, K: u32, N: u32, row0: u32 }

@group(0) @binding(0) var<storage, read>       A: array<u32>;
@group(0) @binding(1) var<storage, read>       B: array<u32>;
@group(0) @binding(2) var<storage, read_write> C: array<u32>;
@group(0) @binding(3) var<uniform>             d: Dims;

const T: u32 = 16u;
var<workgroup> tA: array<array<u32, 16>, 16>;
var<workgroup> tB: array<array<u32, 16>, 16>;

@compute @workgroup_size(16, 16)
fn main(@builtin(local_invocation_id) l: vec3<u32>, @builtin(workgroup_id) w: vec3<u32>) {
  let row = d.row0 + w.y * T + l.y;
  let col = w.x * T + l.x;
  var acc: u32 = 0u;
  let tiles = (d.K + T - 1u) / T;
  for (var t: u32 = 0u; t < tiles; t = t + 1u) {
    let ka = t * T + l.x;
    let kb = t * T + l.y;
    tA[l.y][l.x] = select(0u, A[row * d.K + ka], row < d.M && ka < d.K);
    tB[l.y][l.x] = select(0u, B[kb * d.N + col], kb < d.K && col < d.N);
    workgroupBarrier();
    for (var i: u32 = 0u; i < T; i = i + 1u) {
      acc = acc + tA[l.y][i] * tB[i][l.x];
    }
    workgroupBarrier();
  }
  if (row < d.M && col < d.N) {
    C[row * d.N + col] = acc;
  }
}
