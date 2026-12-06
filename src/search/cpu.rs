//! The CPU engine: every core, the SHA-256 instructions where the CPU has them (through `sha2`).

use super::{Engine, Job};
use rayon::prelude::*;

pub struct CpuEngine {
    job: Option<Job>,
    threads: usize,
}

impl CpuEngine {
    pub fn new() -> Self {
        CpuEngine { job: None, threads: rayon::current_num_threads() }
    }
}

impl Default for CpuEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine for CpuEngine {
    fn name(&self) -> String {
        format!("CPU, {} threads", self.threads)
    }

    fn is_gpu(&self) -> bool {
        false
    }

    fn prepare(&mut self, job: &Job) -> anyhow::Result<()> {
        self.job = Some(job.clone());
        Ok(())
    }

    fn run(&mut self, base: u32, count: u32) -> anyhow::Result<Vec<u32>> {
        let job = self.job.as_ref().ok_or_else(|| anyhow::anyhow!("no job"))?;
        const PIECE: u64 = 4096;
        let pieces = (count as u64).div_ceil(PIECE);
        let mut hits: Vec<u32> = (0..pieces)
            .into_par_iter()
            .flat_map_iter(|p| {
                let lo = base as u64 + p * PIECE;
                let hi = (lo + PIECE).min(base as u64 + count as u64);
                (lo..hi).map(|x| x as u32).filter(|&lt| job.test(lt)).collect::<Vec<_>>()
            })
            .collect();
        hits.sort_unstable();
        Ok(hits)
    }
}
