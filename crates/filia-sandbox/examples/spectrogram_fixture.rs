//! A result with the audio analysis' spectrograms, for the UI tests (ui/e2e): takes a result
//! file, adds phase 5 with two spectrograms of one file (an audio file and an audio stream of a
//! video, a tone in the beacon band) drawn by the host's own code (`vm::spectrogram_png`, from
//! raw levels as the VM hands them back), and an FM-118 finding, and writes it to OUT.
//!   cargo run -p filia-sandbox --example spectrogram_fixture -- IN.filia OUT.filia
//! Prints the path of the file that got the pictures.

#[cfg(target_os = "linux")]
fn main() {
    use filia_core::{Finding, RuleInfo, SandboxArtifact, SandboxFile, SandboxPhase, Severity};
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [input, output] = args.as_slice() else {
        eprintln!("usage: spectrogram_fixture IN.filia OUT.filia");
        std::process::exit(2);
    };
    let store = filia_store::Store::open(std::path::Path::new(input)).expect("open the result");
    let mut r = store.load_report().expect("load the result");
    drop(store);
    let file = r
        .files
        .iter()
        .find(|f| {
            f.path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("mp3"))
        })
        .unwrap_or(&r.files[0])
        .id;
    // levels as filia-audio-analyze --levels writes them: rows from Nyquist (top) to 0 Hz
    let levels = |rate: f64, tone_hz: f64| {
        let (w, h) = (400usize, 512usize);
        let mut b = b"FSPG".to_vec();
        b.extend_from_slice(&(w as u32).to_le_bytes());
        b.extend_from_slice(&(h as u32).to_le_bytes());
        let tone_row = h - 1 - (tone_hz / (rate / 2.0) * h as f64) as usize;
        for y in 0..h {
            for x in 0..w {
                let speech = if y > h * 3 / 4 { 150 } else { 40 };
                let v = if y.abs_diff(tone_row) <= 1 && x % 100 < 70 {
                    250
                } else {
                    speech - ((x * 7 + y * 13) % 30) as u8
                };
                b.push(v);
            }
        }
        filia_sandbox::vm::spectrogram_png(&b).expect("levels draw")
    };
    let pics = vec![
        SandboxArtifact::png(
            "audio-spectrogram-0.png".into(),
            "audio".into(),
            44100,
            12_000,
            levels(44100.0, 19_500.0),
        ),
        SandboxArtifact::png(
            "audio-spectrogram-1.png".into(),
            "audio stream 2 (aac, eng, 12.0 s)".into(),
            48000,
            12_000,
            levels(48000.0, 18_000.0),
        ),
    ];
    r.sandbox = Some(SandboxPhase {
        select: "in-scope".into(),
        selection: "photos, videos and audio".into(),
        status: "done".into(),
        message: "1 file opened in the VM sandbox".into(),
        matched: 1,
        files: vec![SandboxFile {
            file,
            reason: "audio".into(),
            outcome: "opened".into(),
            runs: Vec::new(),
            artifacts: pics,
        }],
    });
    let ins = r.inspection.get_or_insert_with(Default::default);
    ins.findings.push(Finding {
        file,
        rule: "FM-118".into(),
        severity: Severity::Low,
        detail: "audio: near-ultrasonic carrier at 19500 Hz (possible tracking beacon)".into(),
        offset: None,
        evidence: None,
    });
    if !ins.rules.iter().any(|x| x.id == "FM-118") {
        ins.rules.push(RuleInfo {
            id: "FM-118".into(),
            severity: Severity::Low,
            title: "Tracking signal in the audio".into(),
            description: "A near-ultrasonic carrier or infrasound in the decoded audio.".into(),
            references: Vec::new(),
            ruleset: "filia-sandbox".into(),
        });
    }
    filia_store::write_report(&r, std::path::Path::new(output)).expect("write the result");
    println!("{}", r.files[file].path.display());
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("the sandbox (and this fixture) is Linux-only");
    std::process::exit(1);
}
