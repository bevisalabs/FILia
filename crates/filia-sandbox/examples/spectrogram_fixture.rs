//! A result with the audio analysis' spectrograms, for the UI tests (ui/e2e): takes a result
//! file, adds phase 5 with two spectrograms of one file (an audio file and an audio stream of a
//! video, a tone in the beacon band) drawn by the host's own code (`vm::spectrogram_png`, from
//! raw levels as the VM hands them back), and an FM-118 finding, and writes it to OUT.
//!   cargo run -p filia-sandbox --example spectrogram_fixture -- IN.filia OUT.filia
//! Prints the path of the file that got the pictures.
//!
//! With `FILE_NAME DIR` (the README screenshots, scripts/screenshots.sh), the pictures and
//! findings are real instead: DIR holds `analysis.json` and `spectrogram-0.lvl` as
//! `filia-audio-analyze FILE --compact --levels DIR/spectrogram-0.lvl` writes them for the
//! file named FILE_NAME, read by the same code as a VM result (`vm::spectrograms`,
//! `vm::analysis_findings`).

#[cfg(target_os = "linux")]
fn main() {
    use filia_core::{Finding, RuleInfo, SandboxFile, SandboxPhase, Severity};
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (input, output, real) = match args.as_slice() {
        [i, o] => (i, o, None),
        [i, o, name, dir] => (i, o, Some((name.as_str(), std::path::Path::new(dir)))),
        _ => {
            eprintln!("usage: spectrogram_fixture IN.filia OUT.filia [FILE_NAME ANALYSIS_DIR]");
            std::process::exit(2);
        }
    };
    let store = filia_store::Store::open(std::path::Path::new(input)).expect("open the result");
    let mut r = store.load_report().expect("load the result");
    drop(store);
    let file = r
        .files
        .iter()
        .find(|f| match real {
            Some((name, _)) => f.path.file_name().is_some_and(|n| n == name),
            None => f
                .path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("mp3")),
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
    let (pics, found) = match real {
        Some((_, dir)) => {
            let found: Vec<Finding> = filia_sandbox::vm::analysis_findings(dir, "audio", &[])
                .into_iter()
                .map(|f| Finding {
                    file,
                    rule: f.rule,
                    severity: f.severity,
                    detail: f.detail,
                    offset: None,
                    evidence: None,
                })
                .collect();
            (filia_sandbox::vm::spectrograms(dir), found)
        }
        None => (fixture_pictures(&levels), vec![fixture_finding(file)]),
    };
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
            android: String::new(),
        }],
        android: None,
    });
    let ins = r.inspection.get_or_insert_with(Default::default);
    ins.findings.extend(found);
    if real.is_some() {
        let infos = filia_sandbox::rule_infos(&ins.findings);
        ins.rules.retain(|x| !infos.iter().any(|i| i.id == x.id));
        ins.rules.extend(infos);
    } else if !ins.rules.iter().any(|x| x.id == "FM-118") {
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

#[cfg(target_os = "linux")]
fn fixture_pictures(levels: &dyn Fn(f64, f64) -> Vec<u8>) -> Vec<filia_core::SandboxArtifact> {
    use filia_core::SandboxArtifact;
    vec![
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
    ]
}

#[cfg(target_os = "linux")]
fn fixture_finding(file: filia_core::FileId) -> filia_core::Finding {
    filia_core::Finding {
        file,
        rule: "FM-118".into(),
        severity: filia_core::Severity::Low,
        detail: "audio: near-ultrasonic carrier at 19500 Hz (possible tracking beacon)".into(),
        offset: None,
        evidence: None,
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("the sandbox (and this fixture) is Linux-only");
    std::process::exit(1);
}
