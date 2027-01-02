//! The questions of `filia config init`. Plain lines on standard input, so
//! they work in every terminal and a pipe can answer them (the tests do).
//! Enter, or the end of the input, takes the suggestion.

use anyhow::Result;
use filia_config::{Preset, Starter};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

/// One answer, trimmed; `None` at the end of the input.
fn line(input: &mut dyn BufRead, out: &mut dyn Write, prompt: &str) -> Result<Option<String>> {
    write!(out, "{prompt}")?;
    out.flush()?;
    let mut s = String::new();
    if input.read_line(&mut s)? == 0 {
        writeln!(out)?;
        return Ok(None);
    }
    Ok(Some(s.trim().to_string()))
}

/// A yes/no question; Enter takes `default`.
pub fn yes_no(
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    question: &str,
    default: bool,
) -> Result<bool> {
    let hint = if default { "[Y/n]" } else { "[y/N]" };
    loop {
        let Some(a) = line(input, out, &format!("{question} {hint} "))? else {
            return Ok(default);
        };
        match a.to_lowercase().as_str() {
            "" => return Ok(default),
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => writeln!(out, "   Please answer y or n.")?,
        }
    }
}

/// A path as it is written into the file: `~/…` inside the home folder.
pub fn shown(p: &Path, home: Option<&Path>) -> String {
    // the home folder as written, or both as the system resolves them
    // (macOS: /var/… is /private/var/…; Windows: short names)
    let rest = home.and_then(|h| {
        p.strip_prefix(h).ok().map(Path::to_path_buf).or_else(|| {
            let (real_p, real_h) = (p.canonicalize().ok()?, h.canonicalize().ok()?);
            real_p.strip_prefix(real_h).ok().map(Path::to_path_buf)
        })
    });
    if let Some(rest) = rest {
        let parts: Vec<String> = rest
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        return if parts.is_empty() {
            "~".to_string()
        } else {
            format!("~/{}", parts.join("/"))
        };
    }
    p.display().to_string()
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// The folders suggested: the current one, or, when that is the home folder,
/// the picture and video folders there are.
pub fn suggested_folders(cwd: &Path, home: Option<&Path>) -> Vec<PathBuf> {
    if let Some(h) = home.filter(|h| same_dir(h, cwd)) {
        let media: Vec<PathBuf> = ["Pictures", "Photos", "Videos", "Movies"]
            .iter()
            .map(|n| h.join(n))
            .filter(|p| p.is_dir())
            .collect();
        if !media.is_empty() {
            return media;
        }
    }
    vec![cwd.to_path_buf()]
}

/// A path as typed or dropped into the terminal: without surrounding quotes.
fn unquote(s: &str) -> &str {
    for q in ['"', '\''] {
        if let Some(inner) = s.strip_prefix(q).and_then(|r| r.strip_suffix(q)) {
            return inner;
        }
    }
    s
}

const CHOICES: &[(&str, &str, Preset)] = &[
    (
        "1",
        "duplicates only: checksums, no content analysis (fastest; the desktop duplicate finder)",
        Preset::Duplicates,
    ),
    (
        "2",
        "static: duplicates, and hidden content in photos, videos, audio, PDFs and archives \
         (archives not unpacked; what `filia scan` does without a setup)",
        Preset::Static,
    ),
    (
        "3",
        "thorough: duplicates, and hidden content in every file, archives unpacked",
        Preset::Thorough,
    ),
    (
        "4",
        "analysis machine: every file identified by content, archives unpacked, then archives, PDFs \
         and media opened in single-use KVM VMs (the VM sandbox) (recommended)",
        Preset::Analysis,
    ),
];

/// The suggested answer of question 2.
const RECOMMENDED: &str = "4";

/// Asks the questions of `filia config init`, with their suggestions.
pub fn ask(
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    cwd: &Path,
    home: Option<&Path>,
) -> Result<Starter> {
    writeln!(
        out,
        "Setting up a FILia scan: 4 questions. Enter takes the suggestion in [brackets]."
    )?;
    writeln!(out)?;

    // 1. the folders
    let suggested: Vec<String> = suggested_folders(cwd, home)
        .iter()
        .map(|p| shown(p, home))
        .collect();
    writeln!(
        out,
        "1. Which folders should FILia scan? Duplicates are found across all of them."
    )?;
    writeln!(out, "   One folder per line; an empty line when done.")?;
    let mut paths: Vec<String> = Vec::new();
    loop {
        let prompt = if paths.is_empty() {
            format!("   Folder [{}]: ", suggested.join(", "))
        } else {
            "   Another folder [done]: ".to_string()
        };
        let Some(a) = line(input, out, &prompt)? else {
            break;
        };
        if a.is_empty() {
            break;
        }
        let p = filia_config::resolve_path(Path::new(unquote(&a)), cwd);
        if p.is_dir() {
            let s = shown(&p, home);
            if !paths.contains(&s) {
                paths.push(s);
            }
        } else if p.exists() {
            writeln!(out, "   {} is a file, not a folder.", p.display())?;
        } else {
            writeln!(
                out,
                "   {} does not exist; check the spelling.",
                p.display()
            )?;
        }
    }
    if paths.is_empty() {
        paths = suggested;
    }
    writeln!(out)?;

    // 2. what to look for
    writeln!(
        out,
        "2. What should `filia scan` look for? (the profile; `filia index` always writes only the checksums)"
    )?;
    for (k, text, _) in CHOICES {
        writeln!(out, "   {k}  {text}")?;
    }
    let preset = loop {
        let Some(a) = line(input, out, &format!("   Choice [{RECOMMENDED}]: "))? else {
            break Preset::default();
        };
        let a = a.to_lowercase();
        if a.is_empty() {
            break Preset::default();
        }
        // "inspect": the static profile's name before 26 Dec 2026
        let a = if a == "inspect" {
            "static".to_string()
        } else {
            a
        };
        match CHOICES.iter().find(|(k, _, p)| *k == a || p.as_str() == a) {
            Some((_, _, p)) => break *p,
            None => writeln!(out, "   Please type 1, 2, 3 or 4.")?,
        }
    };
    writeln!(out)?;

    // 3. the result file
    writeln!(
        out,
        "3. Where should the result go? A name alone puts it next to the configuration file."
    )?;
    let output = match line(
        input,
        out,
        &format!("   File [{}]: ", filia_config::DEFAULT_OUTPUT),
    )? {
        Some(a) if !a.is_empty() => {
            let a = unquote(&a).to_string();
            let p = Path::new(&a);
            let known = p
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("filia") || e.eq_ignore_ascii_case("json"));
            if known || a == "-" {
                a
            } else {
                format!("{a}.filia")
            }
        }
        _ => String::new(),
    };
    writeln!(out)?;

    // 4. the live page
    writeln!(
        out,
        "4. Show every scan live in the browser? `filia scan --serve` does it for one scan.\n   \
         (Say no if the operating system's scheduler will run this configuration.)"
    )?;
    let serve = yes_no(input, out, "   Live page", false)?;
    writeln!(out)?;

    Ok(Starter {
        paths,
        preset,
        output,
        serve,
        android: crate::sandbox::android_installed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(answers: &str, cwd: &Path, home: Option<&Path>) -> (Starter, String) {
        let mut out = Vec::new();
        let s = ask(&mut answers.as_bytes(), &mut out, cwd, home).unwrap();
        (s, String::from_utf8(out).unwrap())
    }

    #[test]
    fn enter_everywhere_takes_the_suggestions() {
        let d = tempfile::tempdir().unwrap();
        for answers in ["\n\n\n\n", ""] {
            let (s, out) = run(answers, d.path(), None);
            assert_eq!(s.paths, vec![d.path().display().to_string()], "{out}");
            assert_eq!(s.preset, Preset::Analysis);
            assert_eq!(s.output, "");
            assert!(!s.serve);
        }
    }

    #[test]
    fn the_recommended_choice_is_the_default_profile() {
        let (_, _, p) = CHOICES.iter().find(|(k, _, _)| *k == RECOMMENDED).unwrap();
        assert_eq!(*p, Preset::default());
        assert_eq!(Preset::default(), Preset::Analysis);
        // every profile can be chosen, by number or name
        for p in Preset::ALL {
            assert!(CHOICES.iter().any(|(_, _, c)| *c == p), "{p:?}");
            let d = tempfile::tempdir().unwrap();
            let (s, _) = run(&format!("\n{}\n", p.as_str()), d.path(), None);
            assert_eq!(s.preset, p);
        }
    }

    #[test]
    fn at_home_the_media_folders_are_suggested_with_a_tilde() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        std::fs::create_dir(h.join("Pictures")).unwrap();
        std::fs::create_dir(h.join("Videos")).unwrap();
        let (s, out) = run("\n", h, Some(h));
        assert_eq!(s.paths, ["~/Pictures", "~/Videos"]);
        assert!(out.contains("[~/Pictures, ~/Videos]"), "{out}");
        // elsewhere: the current folder
        let (s, _) = run("\n", &h.join("Videos"), Some(h));
        assert_eq!(s.paths, ["~/Videos"]);
        // at home without media folders: home itself
        let empty = tempfile::tempdir().unwrap();
        let (s, _) = run("\n", empty.path(), Some(empty.path()));
        assert_eq!(s.paths, ["~"]);
    }

    #[test]
    fn answers_are_checked_and_asked_again() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        std::fs::create_dir_all(h.join("a b")).unwrap();
        std::fs::create_dir_all(h.join("c")).unwrap();
        std::fs::write(h.join("f"), b"x").unwrap();
        let answers = "nowhere\nf\n'a b'\nc\nc\n\nfive\n3\nresult\nmaybe\ny\n";
        let (s, out) = run(answers, h, Some(h));
        assert_eq!(s.paths, ["~/a b", "~/c"]);
        assert!(out.contains("nowhere does not exist"), "{out}");
        assert!(out.contains("is a file, not a folder"), "{out}");
        assert!(out.contains("Please type 1, 2, 3 or 4"), "{out}");
        assert_eq!(s.preset, Preset::Thorough);
        assert_eq!(s.output, "result.filia");
        assert!(out.contains("Please answer y or n"), "{out}");
        assert!(s.serve);
        // a .json result stays one
        let (s, _) = run("\nduplicates\nr.json\nn\n", h, Some(h));
        assert_eq!(
            (s.preset, s.output.as_str()),
            (Preset::Duplicates, "r.json")
        );
    }

    #[test]
    fn paths_inside_home_are_written_with_a_tilde() {
        let h = Path::new("/home/u");
        assert_eq!(shown(&h.join("Pictures/2024"), Some(h)), "~/Pictures/2024");
        assert_eq!(shown(h, Some(h)), "~");
        assert_eq!(shown(Path::new("/mnt/x"), Some(h)), "/mnt/x");
        assert_eq!(shown(Path::new("/mnt/x"), None), "/mnt/x");
    }
}
