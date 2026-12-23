//! Short-time Fourier transform: Hann-windowed frames, power spectra.

use realfft::RealFftPlanner;

/// Calls `each(frame_index, power)` for every frame of `n` samples (hop
/// `hop`) of `x`; `power` has `n / 2 + 1` bins (|X|², window-normalised).
pub fn stft(x: &[f32], n: usize, hop: usize, mut each: impl FnMut(usize, &[f32])) {
    if x.len() < n || n < 4 || hop == 0 {
        return;
    }
    let mut planner = RealFftPlanner::<f32>::new();
    let fft = planner.plan_fft_forward(n);
    let win: Vec<f32> = (0..n)
        .map(|i| 0.5 - 0.5 * (2.0 * std::f32::consts::PI * i as f32 / n as f32).cos())
        .collect();
    let norm: f32 = win.iter().map(|w| w * w).sum();
    let mut input = fft.make_input_vec();
    let mut spec = fft.make_output_vec();
    let mut power = vec![0f32; n / 2 + 1];
    let mut idx = 0;
    let mut start = 0;
    while start + n <= x.len() {
        for i in 0..n {
            input[i] = x[start + i] * win[i];
        }
        if fft.process(&mut input, &mut spec).is_err() {
            return;
        }
        for (p, c) in power.iter_mut().zip(&spec) {
            *p = c.norm_sqr() / norm;
        }
        each(idx, &power);
        idx += 1;
        start += hop;
    }
}

/// Power in decibels, with a floor.
pub fn db(p: f32) -> f32 {
    10.0 * p.max(1e-20).log10()
}

/// The median of `v` (copied).
pub fn median(v: &[f32]) -> f32 {
    if v.is_empty() {
        return 0.0;
    }
    let mut s = v.to_vec();
    let m = s.len() / 2;
    s.select_nth_unstable_by(m, |a, b| a.total_cmp(b));
    s[m]
}
