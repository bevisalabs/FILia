//! Near-ultrasonic beacons (17.5–22 kHz) and infrasonic markers, after Arp
//! et al. (EuroS&P 2017) and SoniControl's method (own code): first whether
//! the file can carry a beacon at all (sample rate, measured bandwidth),
//! then narrowband carriers that stand out of the band and persist, and an
//! FSK pattern (two or more tones taking turns). Thresholds provisional.

use crate::spectrum::{db, median, stft};

pub const BAND_LOW: f32 = 17_500.0;
pub const BAND_HIGH: f32 = 22_000.0;
/// A carrier: its peak this many dB above the band's median …
pub const PEAK_DB: f32 = 12.0;
/// … for at least this long.
pub const MIN_MS: f32 = 50.0;
/// Known carriers that are not beacons: the 19 kHz FM stereo pilot.
const PILOT: f32 = 19_000.0;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Carrier {
    pub hz: f32,
    pub start_s: f32,
    pub duration_s: f32,
    pub peak_db: f32,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Beacons {
    /// Whether the file can carry a near-ultrasonic beacon at all.
    pub possible: bool,
    pub reason: String,
    /// The highest frequency with content (average spectrum, −70 dB below
    /// its peak).
    pub bandwidth_hz: f32,
    pub carriers: Vec<Carrier>,
    /// FSK: the tones taking turns, and how often the tone changed.
    pub fsk_tones: Vec<f32>,
    pub fsk_changes: usize,
    pub fsk: bool,
    /// Share of the energy below 20 Hz (16,384-sample frames).
    pub infrasonic_share: f32,
    pub infrasonic: bool,
}

/// Analyses mono samples `x` at `rate`.
pub fn analyse(x: &[f32], rate: u32) -> Beacons {
    let mut out = Beacons::default();
    let rate_f = rate as f32;
    let n = 2048usize;
    let hop = 1024usize;
    let bin_hz = rate_f / n as f32;
    let mut avg = vec![0f64; n / 2 + 1];
    let mut frames = 0usize;
    let lo = (BAND_LOW / bin_hz).ceil() as usize;
    let hi = ((BAND_HIGH.min(rate_f / 2.0 - 200.0)) / bin_hz).floor() as usize;
    // per frame: the strongest bin of the band that stands out
    let mut peaks: Vec<Option<(usize, f32)>> = Vec::new();
    stft(x, n, hop, |_, p| {
        frames += 1;
        for (a, v) in avg.iter_mut().zip(p) {
            *a += f64::from(*v);
        }
        if hi <= lo + 8 {
            peaks.push(None);
            return;
        }
        let band = &p[lo..=hi];
        let (k, &pk) = band
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .unwrap_or((0, &0.0));
        let peak = db(pk);
        let at = lo + k;
        let hz = at as f32 * bin_hz;
        // narrowband: above the background on *both* sides (16 bins each,
        // leaving out ±2 bins of leakage), so the edge of a codec lowpass or a
        // broad noise band is no carrier
        let side =
            |a: usize, b: usize| -> Option<f32> { (b > a + 4).then(|| db(median(&p[a..b]))) };
        let left = side(at.saturating_sub(18).max(1), at.saturating_sub(2));
        let right = side((at + 3).min(p.len()), (at + 19).min(p.len()));
        let med = match (left, right) {
            (Some(l), Some(r)) => l.max(r),
            (Some(x), None) | (None, Some(x)) => x,
            _ => f32::MAX,
        };
        // not lost in numerical noise of a silent frame
        let audible: f32 = p[1..lo].iter().sum::<f32>() / lo.max(2) as f32;
        let loud_enough = peak > db(audible) - 70.0 && pk > 1e-12;
        if peak - med >= PEAK_DB && loud_enough && (hz - PILOT).abs() > 60.0 {
            peaks.push(Some((lo + k, peak - med)));
        } else {
            peaks.push(None);
        }
    });
    if frames == 0 {
        out.reason = "too short to analyse".into();
        return out;
    }
    let maxp = avg.iter().copied().fold(0.0f64, f64::max);
    let top = avg
        .iter()
        .rposition(|&v| v > 0.0 && v >= maxp * 1e-7)
        .unwrap_or(0);
    out.bandwidth_hz = top as f32 * bin_hz;
    if rate < 36_000 {
        out.reason = format!(
            "cannot carry one: a sample rate of {rate} Hz ends at {} Hz",
            rate / 2
        );
    } else if out.bandwidth_hz < BAND_LOW && carriers_count(&peaks) == 0 {
        out.reason = format!(
            "cannot carry one: the content stops at {:.1} kHz (codec lowpass)",
            out.bandwidth_hz / 1000.0
        );
    } else {
        out.possible = true;
        out.reason = "the band 17.5–22 kHz is present".into();
    }
    // carriers: the same bin (±1) in consecutive frames
    let min_frames = ((MIN_MS / 1000.0) * rate_f / hop as f32).ceil().max(2.0) as usize;
    let frame_s = hop as f32 / rate_f;
    let mut i = 0;
    let mut runs: Vec<(usize, usize, usize, f32)> = Vec::new(); // bin, start, len, peak
    while i < peaks.len() {
        if let Some((b, pk)) = peaks[i] {
            let mut j = i + 1;
            let mut best = pk;
            while j < peaks.len() && matches!(peaks[j], Some((b2, _)) if b2.abs_diff(b) <= 1) {
                best = best.max(peaks[j].map_or(0.0, |p| p.1));
                j += 1;
            }
            if j - i >= min_frames {
                runs.push((b, i, j - i, best));
            }
            i = j;
        } else {
            i += 1;
        }
    }
    for &(b, s, l, pk) in runs.iter().take(50) {
        out.carriers.push(Carrier {
            hz: b as f32 * bin_hz,
            start_s: s as f32 * frame_s,
            duration_s: l as f32 * frame_s,
            peak_db: pk,
        });
    }
    // FSK: runs of two or more distinct tones that alternate
    let mut tones: Vec<usize> = Vec::new();
    for &(b, ..) in &runs {
        if !tones.iter().any(|&t| t.abs_diff(b) <= 2) {
            tones.push(b);
        }
    }
    let changes = runs
        .windows(2)
        .filter(|w| w[0].0.abs_diff(w[1].0) > 2)
        .count();
    out.fsk_tones = tones.iter().map(|&b| b as f32 * bin_hz).collect();
    out.fsk_changes = changes;
    out.fsk = tones.len() >= 2 && changes >= 6;
    // infrasound
    let mut low = 0f64;
    let mut total = 0f64;
    let big = 16_384usize;
    let lim = (20.0 / (rate_f / big as f32)).floor() as usize;
    stft(x, big, big, |_, p| {
        low += p[1..=lim.max(1)].iter().map(|&v| f64::from(v)).sum::<f64>();
        total += p[1..].iter().map(|&v| f64::from(v)).sum::<f64>();
    });
    if total > 1e-9 {
        out.infrasonic_share = (low / total) as f32;
        out.infrasonic = out.infrasonic_share > 0.5;
    }
    out
}

fn carriers_count(p: &[Option<(usize, f32)>]) -> usize {
    p.iter().filter(|x| x.is_some()).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use filia_testkit::audio::{add_fsk_beacon, music};

    #[test]
    fn clean_music_has_no_beacon() {
        let x = music(44_100 * 5, 44_100, 1);
        let b = analyse(&x, 44_100);
        assert!(b.carriers.is_empty() && !b.fsk && !b.infrasonic, "{b:?}");
    }

    #[test]
    fn fsk_beacon_is_found() {
        let mut x = music(44_100 * 5, 44_100, 1);
        add_fsk_beacon(&mut x, 44_100, 18_500.0, 19_500.0, 100.0, 0.01, 7);
        let b = analyse(&x, 44_100);
        assert!(b.possible && b.fsk, "{b:?}");
        assert!(
            b.fsk_tones.iter().any(|t| (t - 18_500.0).abs() < 50.0),
            "{b:?}"
        );
    }

    #[test]
    fn low_rate_cannot_carry() {
        let x = music(16_000 * 3, 16_000, 1);
        let b = analyse(&x, 16_000);
        assert!(!b.possible && b.reason.contains("16000"), "{b:?}");
    }

    #[test]
    fn infrasound_is_reported() {
        let x: Vec<f32> = (0..44_100 * 4)
            .map(|i| 0.5 * (2.0 * std::f32::consts::PI * 11.0 * i as f32 / 44_100.0).sin())
            .collect();
        assert!(analyse(&x, 44_100).infrasonic);
    }
}
