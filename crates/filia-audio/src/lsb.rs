//! Statistics on the lowest bit plane of integer PCM (lossless sources
//! only): the chi-square attack of Westfeld and Pfitzmann on pairs of values,
//! and Fridrich's RS analysis adapted to 1-D signals (groups of 4 samples).
//! Published detectors reach about 1e-2 false alarms on music, not 1e-4: the
//! results are facts and model features, never a rule above low (AGENTS rule 3).

/// LSB statistics of one channel.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct LsbStats {
    pub samples: usize,
    /// Chi-square on the value pairs (2k, 2k+1): the probability that the
    /// pairs are as equal as LSB replacement makes them (1: embedded).
    pub chi_p: f64,
    /// The same on the first 10 % of the samples (sequential embedding).
    pub chi_p_head: f64,
    /// RS estimate of the share of samples whose LSB was replaced (0–1).
    pub rs_rate: f64,
    /// Mean absolute step between neighbouring samples; RS is informative
    /// only below [`QUIET_STEP`]; on louder material chi-square and RS
    /// say nothing (dither and noise mask the lowest bit).
    pub mean_step: f64,
    pub informative: bool,
}

/// Regularised lower incomplete gamma P(s, x) by series / continued fraction.
fn gamma_p(s: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    let ln_gamma = |z: f64| -> f64 {
        // Lanczos
        let g = 7.0;
        let c = [
            0.999_999_999_999_809_9,
            676.520_368_121_885_1,
            -1_259.139_216_722_402_8,
            771.323_428_777_653_1,
            -176.615_029_162_140_6,
            12.507_343_278_686_905,
            -0.138_571_095_265_720_12,
            9.984_369_578_019_572e-6,
            1.505_632_735_149_311_6e-7,
        ];
        let z = z - 1.0;
        let mut a = c[0];
        let t = z + g + 0.5;
        for (i, &ci) in c.iter().enumerate().skip(1) {
            a += ci / (z + i as f64);
        }
        0.5 * (2.0 * std::f64::consts::PI).ln() + (z + 0.5) * t.ln() - t + a.ln()
    };
    let gln = ln_gamma(s);
    if x < s + 1.0 {
        let mut sum = 1.0 / s;
        let mut del = sum;
        let mut ap = s;
        for _ in 0..1000 {
            ap += 1.0;
            del *= x / ap;
            sum += del;
            if del.abs() < sum.abs() * 1e-12 {
                break;
            }
        }
        (sum.ln() - x + s * x.ln() - gln).exp().clamp(0.0, 1.0)
    } else {
        let mut b = x + 1.0 - s;
        let mut c = 1.0 / 1e-300;
        let mut d = 1.0 / b;
        let mut h = d;
        for i in 1..1000 {
            let an = -(i as f64) * (i as f64 - s);
            b += 2.0;
            d = an * d + b;
            if d.abs() < 1e-300 {
                d = 1e-300;
            }
            c = b + an / c;
            if c.abs() < 1e-300 {
                c = 1e-300;
            }
            d = 1.0 / d;
            let del = d * c;
            h *= del;
            if (del - 1.0).abs() < 1e-12 {
                break;
            }
        }
        (1.0 - (-x + s * x.ln() - gln).exp() * h).clamp(0.0, 1.0)
    }
}

/// Westfeld–Pfitzmann chi-square: p close to 1 means the pairs of values
/// (2k, 2k+1) occur equally often, as after LSB replacement.
pub fn chi_square(x: &[i32]) -> f64 {
    let mut hist = std::collections::HashMap::<i32, (u64, u64)>::new();
    for &v in x {
        let e = hist.entry(v.div_euclid(2)).or_default();
        if v.rem_euclid(2) == 0 {
            e.0 += 1;
        } else {
            e.1 += 1;
        }
    }
    let mut chi = 0.0;
    let mut dof = 0usize;
    for &(a, b) in hist.values() {
        let exp = (a + b) as f64 / 2.0;
        if exp < 5.0 {
            continue;
        }
        chi += (a as f64 - exp).powi(2) / exp;
        dof += 1;
    }
    if dof < 2 {
        return 0.0;
    }
    1.0 - gamma_p((dof - 1) as f64 / 2.0, chi / 2.0)
}

/// RS is informative only where the lowest bit matters against the signal:
/// a mean step between neighbouring samples below this (quiet material).
pub const QUIET_STEP: f64 = 16.0;

fn flip(v: i32) -> i32 {
    v ^ 1
}

fn flip_neg(v: i32) -> i32 {
    // the shifted flip F-1: -1 <-> 0, 1 <-> 2, …
    flip(v + 1) - 1
}

fn smooth(g: &[i32]) -> i64 {
    g.windows(2).map(|w| i64::from((w[1] - w[0]).abs())).sum()
}

/// Regular and singular group counts for mask [0,1,1,0] and its negative.
fn rs_counts(x: &[i32]) -> (f64, f64, f64, f64) {
    let mask = [false, true, true, false];
    let (mut r, mut s, mut rn, mut sn, mut n) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut g2 = [0i32; 4];
    for g in x.as_chunks::<4>().0 {
        let f0 = smooth(g);
        for (i, &m) in mask.iter().enumerate() {
            g2[i] = if m { flip(g[i]) } else { g[i] };
        }
        let f1 = smooth(&g2);
        for (i, &m) in mask.iter().enumerate() {
            g2[i] = if m { flip_neg(g[i]) } else { g[i] };
        }
        let fn1 = smooth(&g2);
        n += 1;
        match f1.cmp(&f0) {
            std::cmp::Ordering::Greater => r += 1,
            std::cmp::Ordering::Less => s += 1,
            _ => {}
        }
        match fn1.cmp(&f0) {
            std::cmp::Ordering::Greater => rn += 1,
            std::cmp::Ordering::Less => sn += 1,
            _ => {}
        }
    }
    let n = n.max(1) as f64;
    (r as f64 / n, s as f64 / n, rn as f64 / n, sn as f64 / n)
}

/// Fridrich's RS estimate of the embedding rate (0–1).
pub fn rs_rate(x: &[i32]) -> f64 {
    if x.len() < 64 {
        return 0.0;
    }
    let (r0, s0, rn0, sn0) = rs_counts(x);
    let flipped: Vec<i32> = x.iter().map(|&v| flip(v)).collect();
    let (r1, s1, rn1, sn1) = rs_counts(&flipped);
    let d0 = r0 - s0;
    let d1 = r1 - s1;
    let dn0 = rn0 - sn0;
    let dn1 = rn1 - sn1;
    let a = 2.0 * (d1 + d0);
    let b = dn0 - dn1 - d1 - 3.0 * d0;
    let c = d0 - dn0;
    let to_p = |z: f64| z / (z - 0.5);
    let ok = |p: f64| (-0.05..=1.05).contains(&p);
    let p = if a.abs() < 1e-12 {
        if b.abs() < 1e-12 {
            return 0.0;
        }
        to_p(-c / b)
    } else {
        let disc = b * b - 4.0 * a * c;
        if disc < 0.0 {
            // no real root: the counts of a fully embedded signal
            return 1.0;
        }
        let r1 = (-b + disc.sqrt()) / (2.0 * a);
        let r2 = (-b - disc.sqrt()) / (2.0 * a);
        let (near, far) = if r1.abs() < r2.abs() {
            (r1, r2)
        } else {
            (r2, r1)
        };
        if ok(to_p(near)) {
            to_p(near)
        } else if ok(to_p(far)) {
            to_p(far)
        } else {
            to_p(near)
        }
    };
    p.clamp(0.0, 1.0)
}

/// The statistics of channel `ch` of interleaved integer samples.
pub fn analyse(int: &[i32], channels: usize, ch: usize) -> LsbStats {
    let x: Vec<i32> = int
        .iter()
        .skip(ch)
        .step_by(channels.max(1))
        .copied()
        .collect();
    let head = &x[..x.len() / 10];
    let mean_step = if x.len() > 1 {
        x.windows(2)
            .map(|w| f64::from((w[1] - w[0]).unsigned_abs()))
            .sum::<f64>()
            / (x.len() - 1) as f64
    } else {
        0.0
    };
    LsbStats {
        samples: x.len(),
        chi_p: chi_square(&x),
        chi_p_head: chi_square(head),
        rs_rate: rs_rate(&x),
        mean_step,
        informative: mean_step < QUIET_STEP,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use filia_testkit::audio::{lsb_embed16, music, to_i16};

    fn quiet() -> Vec<i16> {
        let x: Vec<f32> = music(200_000, 44_100, 5)
            .iter()
            .map(|v| v * 0.003)
            .collect();
        to_i16(&x)
    }

    fn msg() -> Vec<u8> {
        (0..50_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect()
    }

    #[test]
    fn chi_square_sees_equalised_pairs() {
        // a 15-bit source scaled to 16 bits: only even values, pairs very unequal
        let c: Vec<i32> = to_i16(&music(200_000, 44_100, 5))
            .iter()
            .map(|&v| i32::from(v) & !1)
            .collect();
        assert!(chi_square(&c) < 0.01, "{}", chi_square(&c));
        let mut s: Vec<i16> = c.iter().map(|&v| v as i16).collect();
        lsb_embed16(&mut s, &msg(), 1.0);
        let s: Vec<i32> = s.iter().map(|&v| i32::from(v)).collect();
        assert!(chi_square(&s) > 0.9, "{}", chi_square(&s));
    }

    #[test]
    fn rs_estimates_the_rate_on_quiet_material() {
        let c: Vec<i32> = quiet().iter().map(|&v| i32::from(v)).collect();
        assert!(rs_rate(&c) < 0.1, "clean {}", rs_rate(&c));
        assert!(analyse(&c, 1, 0).informative);
        for share in [0.5, 1.0] {
            let mut s = quiet();
            lsb_embed16(&mut s, &msg(), share);
            let s: Vec<i32> = s.iter().map(|&v| i32::from(v)).collect();
            let est = rs_rate(&s);
            assert!((est - share).abs() < 0.2, "share {share}: {est}");
        }
    }
}
