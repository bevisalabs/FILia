//! Echo hiding: the real cepstrum, averaged over frames, shows a peak at the
//! delay of an added echo (0.5–3 ms in published schemes). Reverberant music
//! and high voices make peaks too: information only (proposal §5.5).

use crate::spectrum::stft;
use realfft::RealFftPlanner;

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Echo {
    /// Delay of the strongest cepstral peak in 0.5–3 ms.
    pub peak_ms: f32,
    /// Its height in standard deviations over the range 0.5–6 ms.
    pub z: f32,
    /// z ≥ [`Z_THRESHOLD`] (provisional).
    pub echo_like: bool,
}

pub const Z_THRESHOLD: f32 = 8.0;

pub fn analyse(x: &[f32], rate: u32) -> Echo {
    let n = 2048usize;
    let mut planner = RealFftPlanner::<f32>::new();
    let ifft = planner.plan_fft_inverse(n);
    let mut acc = vec![0f64; n];
    let mut frames = 0usize;
    let mut spec = ifft.make_input_vec();
    let mut out = ifft.make_output_vec();
    stft(x, n, n / 2, |_, p| {
        let energy: f32 = p.iter().sum();
        if energy < 1e-9 {
            return;
        }
        for (s, &v) in spec.iter_mut().zip(p) {
            *s = realfft::num_complex::Complex::new(0.5 * v.max(1e-20).ln(), 0.0);
        }
        if ifft.process(&mut spec, &mut out).is_ok() {
            for (a, &c) in acc.iter_mut().zip(&out) {
                *a += f64::from(c);
            }
            frames += 1;
        }
    });
    let mut e = Echo::default();
    if frames == 0 {
        return e;
    }
    let q0 = (0.0005 * rate as f32) as usize;
    let q1 = ((0.003 * rate as f32) as usize).min(n / 2 - 1);
    let q2 = ((0.006 * rate as f32) as usize).min(n / 2 - 1);
    if q0 < 2 || q1 <= q0 {
        return e;
    }
    let range = &acc[q0..=q2];
    let mean = range.iter().sum::<f64>() / range.len() as f64;
    let sd = (range.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / range.len() as f64).sqrt();
    // lags of 30–34 samples are left out: MP3 and Vorbis files show a
    // cepstral peak there whatever their content (a coding artifact seen in
    // the clean-file run of 23 Dec 2026, at 44.1 and 48 kHz)
    let (k, &pk) = acc[q0..=q1]
        .iter()
        .enumerate()
        .filter(|(i, _)| !(30..=34).contains(&(q0 + i)))
        .max_by(|a, b| a.1.total_cmp(b.1))
        .unwrap_or((0, &0.0));
    e.peak_ms = (q0 + k) as f32 / rate as f32 * 1000.0;
    e.z = if sd > 0.0 {
        ((pk - mean) / sd) as f32
    } else {
        0.0
    };
    e.echo_like = e.z >= Z_THRESHOLD;
    e
}

#[cfg(test)]
mod tests {
    use super::*;
    use filia_testkit::audio::{echo_hide, music};

    #[test]
    fn added_echo_is_found_and_music_is_quiet() {
        let x = music(44_100 * 4, 44_100, 2);
        let clean = analyse(&x, 44_100);
        assert!(!clean.echo_like, "{clean:?}");
        let y = echo_hide(&x, 44, 66, 0.5, 44_100 * 4, &[0]);
        let e = analyse(&y, 44_100);
        assert!(e.echo_like && (e.peak_ms - 1.0).abs() < 0.1, "{e:?}");
    }
}
