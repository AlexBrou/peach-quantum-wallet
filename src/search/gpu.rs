//! The GPU engine, through wgpu: Metal on macOS, Vulkan or DirectX 12 on Linux and Windows.
//!
//! Each job compiles its own kernel: the midstates, the tail blocks, the locktime's place and the bounds of T are
//! written into the WGSL source as constants, the 64 rounds of SHA-256 unrolled, so the compiler folds what does not
//! depend on the locktime and keeps the rest in registers. A job changes only when the fee nonce moves on, after
//! 2^32 tries, so compiling once a job costs nothing that shows. A thread is one locktime.

use super::u256::N;
use super::{DigestJob, Engine, Job, IV};
use std::fmt::Write as _;
use wgpu::util::DeviceExt;

const WG: u32 = 256;
const MAX_HITS: u32 = 4096;
const GRID_X: u32 = 32768;

pub struct GpuEngine {
    device: wgpu::Device,
    queue: wgpu::Queue,
    info: wgpu::AdapterInfo,
    state: Option<Prepared>,
}

struct Prepared {
    job: Job,
    pipeline: wgpu::ComputePipeline,
    bind: wgpu::BindGroup,
    params: wgpu::Buffer,
    hits: wgpu::Buffer,
    readback: wgpu::Buffer,
}

impl GpuEngine {
    pub fn new() -> anyhow::Result<Self> {
        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
            backends: wgpu::Backends::PRIMARY,
            ..wgpu::InstanceDescriptor::new_without_display_handle()
        });
        let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            force_fallback_adapter: false,
            compatible_surface: None,
            ..Default::default()
        }))?;
        let info = adapter.get_info();
        anyhow::ensure!(info.device_type != wgpu::DeviceType::Cpu, "only a software GPU ({}) is available", info.name);
        let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("pqsb-search"),
            required_features: wgpu::Features::empty(),
            required_limits: wgpu::Limits::downlevel_defaults().using_resolution(adapter.limits()),
            ..Default::default()
        }))?;
        Ok(GpuEngine { device, queue, info, state: None })
    }

    pub fn adapter_name(&self) -> String {
        format!("{} ({:?})", self.info.name, self.info.backend)
    }
}

impl Engine for GpuEngine {
    fn name(&self) -> String {
        format!("GPU: {}", self.adapter_name())
    }

    fn is_gpu(&self) -> bool {
        true
    }

    fn prepare(&mut self, job: &Job) -> anyhow::Result<()> {
        let src = shader(job);
        let scope = self.device.push_error_scope(wgpu::ErrorFilter::Validation);
        let module = self.device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("pqsb-search"),
            source: wgpu::ShaderSource::Wgsl(src.into()),
        });
        let pipeline = self.device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
            label: Some("pqsb-search"),
            layout: None,
            module: &module,
            entry_point: Some("main"),
            compilation_options: Default::default(),
            cache: None,
        });
        if let Some(e) = pollster::block_on(scope.pop()) {
            anyhow::bail!("the search kernel did not compile: {e}");
        }
        let mut full: Vec<u32> = Vec::with_capacity(job.targets.len() * 8);
        let mut hi: Vec<u32> = Vec::with_capacity(job.targets.len());
        for t in &job.targets {
            let w = t.words();
            full.extend_from_slice(&w);
            hi.push(w[0]);
        }
        let usage = wgpu::BufferUsages::STORAGE;
        let targets = self.device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("targets"),
            contents: bytemuck::cast_slice(&full),
            usage,
        });
        let targets_hi = self.device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("targets_hi"),
            contents: bytemuck::cast_slice(&hi),
            usage,
        });
        let params = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("params"),
            size: 16,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let hits_size = 4 * (1 + MAX_HITS as u64);
        let hits = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("hits"),
            size: hits_size,
            usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let readback = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("readback"),
            size: hits_size,
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let layout = pipeline.get_bind_group_layout(0);
        let bind = self.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("pqsb-search"),
            layout: &layout,
            entries: &[
                wgpu::BindGroupEntry { binding: 0, resource: params.as_entire_binding() },
                wgpu::BindGroupEntry { binding: 1, resource: targets.as_entire_binding() },
                wgpu::BindGroupEntry { binding: 2, resource: targets_hi.as_entire_binding() },
                wgpu::BindGroupEntry { binding: 3, resource: hits.as_entire_binding() },
            ],
        });
        self.state = Some(Prepared { job: job.clone(), pipeline, bind, params, hits, readback });
        Ok(())
    }

    fn run(&mut self, base: u32, count: u32) -> anyhow::Result<Vec<u32>> {
        let (n, overflow) = self.launch(base, count)?;
        if !overflow {
            let mut v = n;
            v.sort_unstable();
            return Ok(v);
        }
        // More reports than the buffer holds (only at test lengths): halve the range until each part fits.
        anyhow::ensure!(count > 1, "a single locktime overflowed the hit buffer");
        let half = count / 2;
        let mut a = self.run(base, half)?;
        a.extend(self.run(base + half, count - half)?);
        Ok(a)
    }
}

impl GpuEngine {
    /// One launch over base .. base + count: (the reported locktimes, whether the buffer overflowed).
    fn launch(&mut self, base: u32, count: u32) -> anyhow::Result<(Vec<u32>, bool)> {
        let st = self.state.as_ref().ok_or_else(|| anyhow::anyhow!("no job"))?;
        self.queue.write_buffer(&st.params, 0, bytemuck::cast_slice(&[base, count, 0u32, 0u32]));
        self.queue.write_buffer(&st.hits, 0, bytemuck::cast_slice(&[0u32]));
        let groups = count.div_ceil(WG);
        let (gx, gy) = if groups <= GRID_X { (groups, 1) } else { (GRID_X, groups.div_ceil(GRID_X)) };
        let mut enc = self.device.create_command_encoder(&wgpu::CommandEncoderDescriptor { label: Some("search") });
        {
            let mut pass =
                enc.begin_compute_pass(&wgpu::ComputePassDescriptor { label: Some("search"), timestamp_writes: None });
            pass.set_pipeline(&st.pipeline);
            pass.set_bind_group(0, &st.bind, &[]);
            pass.dispatch_workgroups(gx, gy, 1);
        }
        enc.copy_buffer_to_buffer(&st.hits, 0, &st.readback, 0, st.readback.size());
        self.queue.submit([enc.finish()]);
        let (tx, rx) = std::sync::mpsc::channel();
        st.readback.map_async(wgpu::MapMode::Read, .., move |r| {
            let _ = tx.send(r);
        });
        self.device.poll(wgpu::PollType::Wait { submission_index: None, timeout: None })?;
        rx.recv()??;
        let out = {
            let view = st.readback.get_mapped_range(..)?;
            let words: &[u32] = bytemuck::cast_slice(&view);
            let n = words[0];
            let kept = n.min(MAX_HITS) as usize;
            (words[1..1 + kept].to_vec(), n > MAX_HITS)
        };
        st.readback.unmap();
        Ok(out)
    }

    /// The job last prepared (for tests).
    pub fn job(&self) -> Option<&Job> {
        self.state.as_ref().map(|s| &s.job)
    }
}

// ------------------------------------------------------------------------------------------------ the kernel

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

fn arr8(w: &[u32; 8]) -> String {
    let v: Vec<String> = w.iter().map(|x| format!("0x{x:08x}u")).collect();
    format!("array<u32, 8>({})", v.join(", "))
}

/// The 64 rounds, unrolled, as a WGSL function of a state and sixteen words.
fn compress_fn() -> String {
    let mut s = String::new();
    s.push_str("fn compress(st: array<u32, 8>, m: array<u32, 16>) -> array<u32, 8> {\n");
    for i in 0..16 {
        let _ = writeln!(s, "  var w{i}: u32 = m[{i}];");
    }
    s.push_str("  var a = st[0]; var b = st[1]; var c = st[2]; var d = st[3];\n");
    s.push_str("  var e = st[4]; var f = st[5]; var g = st[6]; var h = st[7];\n  var t1: u32; var t2: u32;\n");
    for (i, k) in K256.iter().enumerate() {
        let wi = format!("w{}", i % 16);
        if i >= 16 {
            let w15 = format!("w{}", (i + 1) % 16);
            let w2 = format!("w{}", (i + 14) % 16);
            let w7 = format!("w{}", (i + 9) % 16);
            let _ = writeln!(
                s,
                "  {wi} = {wi} + (rotr({w15}, 7u) ^ rotr({w15}, 18u) ^ ({w15} >> 3u)) + {w7} + (rotr({w2}, 17u) ^ rotr({w2}, 19u) ^ ({w2} >> 10u));"
            );
        }
        let _ = writeln!(
            s,
            "  t1 = h + (rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u)) + ((e & f) ^ (~e & g)) + 0x{k:08x}u + {wi};\n  t2 = (rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u)) + ((a & b) ^ (a & c) ^ (b & c));\n  h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;"
        );
    }
    s.push_str("  return array<u32, 8>(st[0] + a, st[1] + b, st[2] + c, st[3] + d, st[4] + e, st[5] + f, st[6] + g, st[7] + h);\n}\n");
    s
}

/// A WGSL function `name(v: u32) -> array<u32, 8>`: the double SHA-256 of this digest's preimage with the locktime
/// whose bytes in big-endian order are v.
fn digest_fn(name: &str, dj: &DigestJob) -> String {
    let w = dj.words();
    let (q, o) = (dj.lt_off / 4, dj.lt_off % 4);
    let word = |i: usize| -> String {
        let mut e = format!("0x{:08x}u", w[i]);
        if i == q {
            e = format!("({e} | (v >> {}u))", 8 * o);
        }
        if o > 0 && i == q + 1 {
            e = format!("({e} | (v << {}u))", 32 - 8 * o);
        }
        e
    };
    let block = |b: usize| -> String {
        let v: Vec<String> = (0..16).map(|i| word(16 * b + i)).collect();
        format!("array<u32, 16>({})", v.join(", "))
    };
    let mut s = format!("fn {name}(v: u32) -> array<u32, 8> {{\n  var st = compress({}, {});\n", arr8(&dj.mid), block(0));
    if dj.nblocks == 2 {
        let _ = writeln!(s, "  st = compress(st, {});", block(1));
    }
    let _ = writeln!(
        s,
        "  return compress({}, array<u32, 16>(st[0], st[1], st[2], st[3], st[4], st[5], st[6], st[7], 0x80000000u, 0u, 0u, 0u, 0u, 0u, 0u, 256u));\n}}",
        arr8(&IV)
    );
    s
}

/// Straight-line 256-bit helpers on eight 32-bit limbs, most significant first.
fn bigint_fns() -> String {
    let mut s = String::new();
    s.push_str("struct R8 { v: array<u32, 8>, c: u32 }\n");
    // a - b
    s.push_str("fn sub8(a: array<u32, 8>, b: array<u32, 8>) -> R8 {\n  var r: array<u32, 8>; var br = 0u; var t: u32; var b1: u32;\n");
    for i in (0..8).rev() {
        let _ = writeln!(
            s,
            "  t = a[{i}] - b[{i}]; b1 = select(0u, 1u, a[{i}] < b[{i}]); r[{i}] = t - br; br = b1 | select(0u, 1u, t < br);"
        );
    }
    s.push_str("  return R8(r, br);\n}\n");
    // a + b
    s.push_str("fn add8(a: array<u32, 8>, b: array<u32, 8>) -> R8 {\n  var r: array<u32, 8>; var cy = 0u; var t: u32; var c1: u32;\n");
    for i in (0..8).rev() {
        let _ = writeln!(
            s,
            "  t = a[{i}] + b[{i}]; c1 = select(0u, 1u, t < a[{i}]); r[{i}] = t + cy; cy = c1 | select(0u, 1u, r[{i}] < t);"
        );
    }
    s.push_str("  return R8(r, cy);\n}\n");
    // a >= b
    s.push_str("fn ge8(a: array<u32, 8>, b: array<u32, 8>) -> bool {\n");
    for i in 0..8 {
        let _ = writeln!(s, "  if (a[{i}] != b[{i}]) {{ return a[{i}] > b[{i}]; }}");
    }
    s.push_str("  return true;\n}\n");
    s.push_str(
        r#"fn reduce(z: array<u32, 8>) -> array<u32, 8> {
  if (ge8(z, NN)) { return sub8(z, NN).v; }
  return z;
}
fn subm(a: array<u32, 8>, b: array<u32, 8>) -> array<u32, 8> {
  let s = sub8(a, b);
  if (s.c != 0u) { return add8(s.v, NN).v; }
  return s.v;
}
fn dblm(a: array<u32, 8>) -> array<u32, 8> {
  let s = add8(a, a);
  if (s.c != 0u || ge8(s.v, NN)) { return sub8(s.v, NN).v; }
  return s.v;
}
fn fold(u: array<u32, 8>) -> array<u32, 8> {
  let n = sub8(NN, u).v;
  if (ge8(n, u)) { return u; }
  return n;
}
"#,
    );
    s
}

/// The whole kernel of a job.
pub fn shader(job: &Job) -> String {
    let m = job.targets.len();
    let mut s = String::new();
    let _ = writeln!(
        s,
        r#"// Generated for one job of the PQSB P2WSH search: a thread is one locktime.
struct Params {{ base: u32, count: u32, p0: u32, p1: u32 }}
struct Hits {{ count: atomic<u32>, lts: array<u32, {MAX_HITS}> }}
@group(0) @binding(0) var<uniform> params: Params;
@group(0) @binding(1) var<storage, read> targets: array<u32>;
@group(0) @binding(2) var<storage, read> targets_hi: array<u32>;
@group(0) @binding(3) var<storage, read_write> hits: Hits;
const M: u32 = {m}u;
const NN = {nn};
const AA = {aa};
const LL = {ll};
fn rotr(x: u32, n: u32) -> u32 {{ return (x >> n) | (x << (32u - n)); }}
"#,
        nn = arr8(&N.words()),
        aa = arr8(&job.a.words()),
        ll = arr8(&job.l.words()),
    );
    s.push_str(&compress_fn());
    s.push_str(&digest_fn("digest_x", &job.x));
    s.push_str(&digest_fn("digest_y", &job.y));
    s.push_str(&bigint_fns());
    s.push_str(
        r#"fn passes_at(d: array<u32, 8>, i: u32) -> bool {
  let o = 8u * i;
  let c = array<u32, 8>(targets[o], targets[o + 1u], targets[o + 2u], targets[o + 3u],
                        targets[o + 4u], targets[o + 5u], targets[o + 6u], targets[o + 7u]);
  let u = fold(subm(d, c));
  return ge8(u, AA) && ge8(LL, u);
}

@compute @workgroup_size(256)
fn main(@builtin(workgroup_id) wg: vec3<u32>, @builtin(num_workgroups) nwg: vec3<u32>,
        @builtin(local_invocation_index) li: u32) {
  let idx = (wg.y * nwg.x + wg.x) * 256u + li;
  if (idx >= params.count) { return; }
  let lt = params.base + idx;
  let v = ((lt & 0xffu) << 24u) | ((lt & 0xff00u) << 8u) | ((lt >> 8u) & 0xff00u) | (lt >> 24u);
  let z1 = reduce(digest_x(v));
  let z0 = reduce(digest_y(v));
  let d = dblm(subm(z0, z1));
  var lo = 0u;
  var hi = M;
  loop {
    if (lo >= hi) { break; }
    let mid = (lo + hi) / 2u;
    if (targets_hi[mid] <= d[0]) { lo = mid + 1u; } else { hi = mid; }
  }
  if (passes_at(d, (lo + M - 1u) % M) || passes_at(d, lo % M)) {
    let slot = atomicAdd(&hits.count, 1u);
    if (slot < "#,
    );
    let _ = write!(s, "{MAX_HITS}u");
    s.push_str(") { hits.lts[slot] = lt; }\n  }\n}\n");
    s
}

