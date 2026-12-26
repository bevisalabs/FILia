//! The sandbox sub-bundles (ARCHITECTURE 0.2, "Sandbox bundles and the Android guest"): which
//! ones the selection for analysis (`[sandbox] guests`, `watermark`) needs, which are
//! installed (their MANIFEST, as `vm/install-image.sh` and `android-spike/install-android.sh`
//! leave them under the data folder), and what does not fit. Only reads; the bundles are built
//! by the user's `crates/filia-sandbox/bundle.sh` on an online machine.

use std::fs;
use std::path::{Path, PathBuf};

/// One installed sub-bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// `"linux"` or `"android"`.
    pub guest: &'static str,
    pub version: String,
    pub dir: PathBuf,
    /// Linux: the watermark runtime it carries (`"off"`, `"onnx"`, `"full"`; bundles from before
    /// the selection carry the whole runtime: `"full"`). Android: `None`.
    pub watermark: Option<&'static str>,
    /// Android: activated (templates and snapshot in the RAM folder). Linux: always true.
    pub active: bool,
}

/// The sub-bundles the selection needs, in build order: Android's network runs need the Linux
/// sub-bundle's sink, so `android` always brings `linux`.
pub fn needed(guests: &[String]) -> Vec<&'static str> {
    let android = guests.iter().any(|g| g == "android");
    let linux = android || guests.iter().any(|g| g == "linux");
    let mut v = Vec::new();
    if linux {
        v.push("linux");
    }
    if android {
        v.push("android");
    }
    v
}

/// The command that builds the selection (`crates/filia-sandbox/bundle.sh` in FILia's source).
pub fn bundle_command(guests: &[String], watermark: &str, version: &str) -> String {
    format!(
        "crates/filia-sandbox/bundle.sh --guests {} --watermark {} --version {} --out DIR",
        needed(guests).join(","),
        watermark,
        version
    )
}

fn manifest(dir: &Path) -> Option<String> {
    let s = fs::read(dir.join("MANIFEST")).ok()?;
    // written by FILia's recipe, but on the user's disk: printable ASCII only, bounded
    Some(
        String::from_utf8_lossy(&s[..s.len().min(1 << 20)])
            .chars()
            .map(|c| {
                if c == '\n' || (' '..='~').contains(&c) {
                    c
                } else {
                    '?'
                }
            })
            .collect(),
    )
}

fn by_newest(mut v: Vec<Installed>) -> Vec<Installed> {
    let t = |i: &Installed| fs::metadata(&i.dir).and_then(|m| m.modified()).ok();
    v.sort_by(|a, b| t(b).cmp(&t(a)).then_with(|| b.version.cmp(&a.version)));
    v
}

/// The installed sub-bundles under `data` (`~/.local/share/filia`), newest first per guest.
/// `ram`: the Android RAM folder (`/run/filia-vb`), where activation puts templates and snapshot.
pub fn installed(data: &Path, ram: &Path) -> Vec<Installed> {
    let mut out = Vec::new();
    for (guest, sub, head) in [
        ("linux", "vm", "filia-sandbox-vm"),
        ("android", "android", "filia-sandbox-android"),
    ] {
        let mut found = Vec::new();
        for e in fs::read_dir(data.join(sub)).into_iter().flatten().flatten() {
            let dir = e.path();
            let Some(m) = manifest(&dir) else { continue };
            let mut first = m.lines().next().unwrap_or("").split_whitespace();
            if first.next() != Some(head) {
                continue;
            }
            let Some(version) = first.next().map(str::to_string) else {
                continue;
            };
            let watermark = (guest == "linux").then(|| {
                match m
                    .lines()
                    .find_map(|l| l.strip_prefix("watermark "))
                    .map(str::trim)
                {
                    Some("none") => "off",
                    Some("onnx") => "onnx",
                    _ => "full",
                }
            });
            let active = guest == "linux"
                || ram
                    .join(format!("android-{version}"))
                    .join("snap/SNAP.txt")
                    .is_file();
            found.push(Installed {
                guest,
                version,
                dir,
                watermark,
                active,
            });
        }
        out.extend(by_newest(found));
    }
    out
}

/// The analyses an installed Linux sub-bundle can run (vm::ANALYSES), from its MANIFEST:
/// `watermark` with a watermark runtime, `steganalysis` with the stego-detect tool (and the
/// runtime), `audio` with the audio analyser. Android sub-bundles: none.
pub fn image_analyses(i: &Installed) -> Vec<&'static str> {
    if i.guest != "linux" {
        return Vec::new();
    }
    let m = manifest(&i.dir).unwrap_or_default();
    let value = |k: &str| {
        m.lines()
            .find_map(|l| l.strip_prefix(k).and_then(|r| r.strip_prefix(' ')))
            .map(str::trim)
            .unwrap_or("")
            .to_string()
    };
    let mut v = Vec::new();
    let runtime = i.watermark.unwrap_or("full") != "off";
    if runtime {
        v.push("watermark");
    }
    let stego = value("steganalysis");
    if runtime && !stego.is_empty() && stego != "none" {
        v.push("steganalysis");
    }
    let audio = value("audio");
    if !audio.is_empty() && audio != "none" {
        v.push("audio");
    }
    v
}

/// What does not fit between the selection and the installed sub-bundles (the newest of each
/// guest is the one used): one line each, empty if everything is in place.
pub fn problems(guests: &[String], watermark: &str, inst: &[Installed]) -> Vec<String> {
    let mut v = Vec::new();
    let newest = |g: &str| inst.iter().find(|i| i.guest == g);
    for g in needed(guests) {
        match newest(g) {
            None => v.push(format!(
                "{g}: selected{}, but no {g} sub-bundle is installed",
                if g == "linux" && !guests.iter().any(|x| x == "linux") {
                    " (its sink, for android)"
                } else {
                    ""
                }
            )),
            Some(i) if !i.active => v.push(format!(
                "android {}: installed but not activated (after a reboot: install-android.sh --activate {})",
                i.version,
                i.dir.display()
            )),
            Some(i) => {
                let have = i.watermark.unwrap_or("full");
                let rank = |w: &str| match w {
                    "off" => 0,
                    "onnx" => 1,
                    _ => 2,
                };
                if g == "linux" && rank(watermark) > rank(have) {
                    v.push(format!(
                        "linux {}: watermark = \"{watermark}\" is selected, but this sub-bundle carries the runtime \"{have}\": bundle it again",
                        i.version
                    ));
                }
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn put(dir: &Path, text: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("MANIFEST"), text).unwrap();
    }

    #[test]
    fn android_brings_linux() {
        assert_eq!(needed(&g(&["linux"])), ["linux"]);
        assert_eq!(needed(&g(&["android"])), ["linux", "android"]);
        assert_eq!(needed(&g(&["android", "linux"])), ["linux", "android"]);
        assert!(needed(&g(&[])).is_empty());
        assert_eq!(
            bundle_command(&g(&["android"]), "onnx", "1.2"),
            "crates/filia-sandbox/bundle.sh --guests linux,android --watermark onnx --version 1.2 --out DIR"
        );
    }

    #[test]
    fn installed_and_problems() {
        let t = tempfile::tempdir().unwrap();
        let (data, ram) = (t.path().join("data"), t.path().join("ram"));
        // nothing installed: every needed sub-bundle is missing
        let p = problems(&g(&["android"]), "off", &installed(&data, &ram));
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p[0].contains("its sink"));

        put(&data.join("vm/a"), "filia-sandbox-vm a\nwatermark none\n");
        put(&data.join("android/a"), "filia-sandbox-android a\n");
        put(&data.join("vm/junk"), "something else\n");
        let i = installed(&data, &ram);
        assert_eq!(i.len(), 2);
        assert_eq!(i[0].watermark, Some("off"));
        assert!(!i[1].active);
        let p = problems(&g(&["linux", "android"]), "onnx", &i);
        assert!(
            p.iter().any(|l| l.contains("carries the runtime \"off\"")),
            "{p:?}"
        );
        assert!(p.iter().any(|l| l.contains("not activated")), "{p:?}");

        // activated, and a bundle from before the selection: the whole runtime
        fs::create_dir_all(ram.join("android-a/snap")).unwrap();
        fs::write(ram.join("android-a/snap/SNAP.txt"), "").unwrap();
        put(&data.join("vm/a"), "filia-sandbox-vm a\n");
        let i = installed(&data, &ram);
        assert!(i[1].active);
        assert!(problems(&g(&["android"]), "full", &i).is_empty());
    }

    #[test]
    fn the_analyses_an_image_can_run() {
        let t = tempfile::tempdir().unwrap();
        let (data, ram) = (t.path().join("data"), t.path().join("ram"));
        put(
            &data.join("vm/a"),
            "filia-sandbox-vm a\nwatermark none\naudio none\n",
        );
        assert!(image_analyses(&installed(&data, &ram)[0]).is_empty());
        put(
            &data.join("vm/a"),
            "filia-sandbox-vm a\nwatermark onnx\nsteganalysis m6-1 jpeglib-1.0.2\naudio filia-audio-0.2.0\n",
        );
        assert_eq!(
            image_analyses(&installed(&data, &ram)[0]),
            ["watermark", "steganalysis", "audio"]
        );
        // before the selection: the whole watermark runtime, no stego tool, no audio analyser
        put(&data.join("vm/a"), "filia-sandbox-vm a\n");
        assert_eq!(image_analyses(&installed(&data, &ram)[0]), ["watermark"]);
    }
}
