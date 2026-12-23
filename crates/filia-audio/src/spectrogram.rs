//! A spectrogram as a PNG for the report: time left to right, 0 Hz at the
//! bottom to the Nyquist frequency at the top, level in dB as colour.

use crate::spectrum::{db, stft};

/// At most this many columns.
pub const MAX_WIDTH: usize = 1600;

fn colour(v: f32) -> [u8; 3] {
    // black → blue → red → yellow → white
    let v = v.clamp(0.0, 1.0);
    let stops = [
        (0.0, [0.0, 0.0, 0.0]),
        (0.25, [0.0, 0.0, 0.6]),
        (0.5, [0.8, 0.0, 0.2]),
        (0.75, [1.0, 0.8, 0.0]),
        (1.0, [1.0, 1.0, 1.0]),
    ];
    for w in stops.windows(2) {
        let (a, ca) = w[0];
        let (b, cb) = w[1];
        if v <= b {
            let t = (v - a) / (b - a);
            let mut c = [0u8; 3];
            for i in 0..3 {
                c[i] = ((ca[i] + t * (cb[i] - ca[i])) * 255.0) as u8;
            }
            return c;
        }
    }
    [255, 255, 255]
}

/// The PNG bytes of the spectrogram of mono `x`.
pub fn png(x: &[f32]) -> Result<Vec<u8>, String> {
    let n = 1024usize;
    let height = n / 2;
    let frames = x.len().saturating_sub(n) / 256 + 1;
    let hop = (frames.div_ceil(MAX_WIDTH) * 256).max(256);
    let mut cols: Vec<Vec<f32>> = Vec::new();
    stft(x, n, hop, |_, p| {
        cols.push(p[1..=height].iter().map(|&v| db(v)).collect())
    });
    if cols.is_empty() {
        return Err("too short for a spectrogram".into());
    }
    let max = cols.iter().flatten().copied().fold(f32::MIN, f32::max);
    let width = cols.len();
    let mut img = vec![0u8; width * height * 3];
    for (xcol, col) in cols.iter().enumerate() {
        for (k, &v) in col.iter().enumerate() {
            let y = height - 1 - k;
            let c = colour((v - (max - 100.0)) / 100.0);
            let i = (y * width + xcol) * 3;
            img[i..i + 3].copy_from_slice(&c);
        }
    }
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, width as u32, height as u32);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().map_err(|e| e.to_string())?;
        w.write_image_data(&img).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn writes_a_png() {
        let x = filia_testkit::audio::music(44_100, 44_100, 1);
        let p = super::png(&x).unwrap();
        assert!(p.starts_with(b"\x89PNG\r\n\x1a\n"));
    }
}
