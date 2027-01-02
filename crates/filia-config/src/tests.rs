use super::*;

fn ok(text: &str) -> Config {
    parse(text, "t.toml").unwrap_or_else(|e| panic!("{e}"))
}

fn err(text: &str) -> String {
    parse(text, "t.toml").expect_err("should fail").0
}

#[test]
fn defaults_are_filia_without_a_file() {
    let c = ok("version = 1");
    assert_eq!(c, Config::default());
    assert_eq!(c.scan.prefix_size, filia_core::DEFAULT_PREFIX_SIZE);
    assert_eq!(c.scan.prefix_size, 51_200);
    assert_eq!(c.scan.min_size, 0);
    assert!(c.scan.ignore_files);
    assert!(!c.scan.follow_symlinks);
    assert_eq!(c.output.file, Path::new("filia-report.filia"));
    assert_eq!(c.output.keep, 1);
    // the built-in "static" profile (26 Dec 2026): every static check, no sandbox
    assert!(c.inspect.enabled);
    assert!(!c.sandbox.enabled);
    assert!(c.bundle.is_default());
    assert_eq!(c.inspect.scope, Scope::Media);
    assert_eq!(c.inspect.time_limit, 300);
    assert!(!c.inspect.open_archives);
    assert_eq!(c.performance.threads, 0);
}

#[test]
fn every_key_parses_with_sizes_and_durations() {
    let c = ok(r#"
version = 1
[scan]
paths = ["a", "/b"]
exclude = ["*.tmp"]
exclude_from = ["ex.txt"]
ignore_files = false
follow_symlinks = true
min_size = "4KiB"
prefix_size = 1024
[output]
file = "r.json"
keep = 3
json_pretty = true
[inspect]
enabled = true
scope = "all"
rules = ["rules"]
time_limit = "5m"
open_archives = true
[inspect.yara]
rulesets = []
[inspect.magika]
enabled = false
[inspect.model]
enabled = false
[sandbox]
enabled = true
select = "containers"
min_severity = "high"
also_rules = ["FM-063", "FM-00*"]
also_signals = ["unpack:*"]
max_time = "8h"
engine = "podman"
runtime = "runsc"
allow_shared_kernel = true
tools = ["7z", "pdfdetach"]
timeout = "2m"
memory = "512m"
disk = "1GiB"
parallel = 2
[serve]
enabled = true
bind = "::1"
port = 7777
open = false
[performance]
threads = 4
split_rules = true
"#);
    assert_eq!(c.scan.min_size, 4096);
    assert_eq!(c.scan.prefix_size, 1024);
    assert_eq!(c.inspect.time_limit, 300);
    assert_eq!(c.inspect.scope, Scope::All);
    assert_eq!(c.output.keep, 3);
    assert_eq!(c.performance.threads, 4);
    assert!(c.sandbox.enabled);
    assert_eq!(c.sandbox.select, SandboxSelect::Containers);
    assert_eq!(c.sandbox.min_severity, MinSeverity::High);
    assert_eq!(c.sandbox.max_time, 8 * 3600);
    assert_eq!(c.sandbox.timeout, 120);
    assert_eq!(c.sandbox.disk, 1 << 30);
    assert_eq!(c.sandbox.tools, ["7z", "pdfdetach"]);
    assert_eq!(c.serve.bind.to_string(), "::1");
    assert_eq!(c.serve.port, 7777);
    assert!(!c.serve.open);
    assert_eq!(
        ok("version = 1\n[inspect]\ntime_limit = 0")
            .inspect
            .time_limit,
        0
    );
    assert_eq!(
        ok("version = 1\n[inspect]\ntime_limit = \"1h\"")
            .inspect
            .time_limit,
        3600
    );
    assert_eq!(
        ok("version = 1\n[inspect]\ntime_limit = \"90s\"")
            .inspect
            .time_limit,
        90
    );
}

#[test]
fn every_key_is_listed() {
    // KEYS (used for --set and the messages) matches the structure (the
    // optional keys set, so that they are written)
    let mut c = Config::default();
    c.inspect.models = Some("m.tar".into());
    c.inspect.models_manifest = Some("m.toml".into());
    c.sandbox.vm_version = "1".into();
    c.sandbox.vm_scripts = "s".into();
    c.sandbox.android_quiet = "short".into();
    c.sandbox.analyses = vec!["auto".into()];
    c.sandbox.android_max_time = 3600;
    c.bundle.models = vec!["m".into()];
    c.bundle.manifest = "b.toml".into();
    c.bundle.manifests = vec!["c.toml".into()];
    c.bundle.builtin = false;
    let t = toml::Table::try_from(c).unwrap();
    fn walk(prefix: &str, t: &toml::Table, out: &mut Vec<String>) {
        for (k, v) in t {
            let full = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            out.push(full.clone());
            if let toml::Value::Table(inner) = v {
                walk(&full, inner, out);
            }
        }
    }
    let mut found = Vec::new();
    walk("", &t, &mut found);
    found.sort();
    let mut keys: Vec<String> = KEYS.iter().map(|k| k.to_string()).collect();
    keys.sort();
    assert_eq!(found, keys);
}

#[test]
fn errors_name_file_line_column_and_key() {
    let e = err("version = 1\n[inspect]\nenabled = true\ntime_limit = \"5 minutes\"\n");
    assert!(e.starts_with("t.toml:4:14: inspect.time_limit: "), "{e}");
    assert!(e.contains("\"5 minutes\" is not a duration"), "{e}");

    let e = err("version = 1\n[scan]\nmin_size = \"12 parsecs\"\n");
    assert!(e.starts_with("t.toml:3:"), "{e}");
    assert!(e.contains("scan.min_size"), "{e}");
    assert!(e.contains("is not a size"), "{e}");

    let e = err("version = 1\n[scan]\nfollow_symlinks = \"yes\"\n");
    assert!(e.starts_with("t.toml:3:"), "{e}");
    assert!(e.contains("scan.follow_symlinks"), "{e}");

    let e = err("version = 1\n[scan\n");
    assert!(e.starts_with("t.toml:2:"), "{e}");
}

#[test]
fn unknown_keys_are_errors_with_a_suggestion() {
    let e = err("version = 1\n\n[scan]\nexlude = [\"x\"]\n");
    assert_eq!(
        e,
        "t.toml:4:1: unknown key `scan.exlude` (did you mean `scan.exclude`?)"
    );
    let e = err("version = 1\n[sandbox]\nselcet = \"all\"\n");
    assert!(
        e.contains("unknown key `sandbox.selcet` (did you mean `sandbox.select`?)"),
        "{e}"
    );
    // the reserved table of 0.2.0 development builds is gone
    let e = err("version = 1\n[inspect.sandbox]\nmode = \"off\"\n");
    assert!(e.contains("unknown key `inspect.sandbox`"), "{e}");
    let e = err("version = 1\n[scna]\n");
    assert!(
        e.contains("unknown key `scna` (did you mean `scan`?)"),
        "{e}"
    );
    let e = err("version = 1\n[output]\nwhatever = 1\n");
    assert!(
        e.contains("unknown key `output.whatever` (known keys here:"),
        "{e}"
    );
}

#[test]
fn version_is_required_and_checked() {
    assert!(err("[scan]\n").contains("`version = 1` is missing"));
    let e = err("version = 2\n[scan]\nnew_key = 1\n");
    assert!(e.contains("version 2 needs a newer FILia"), "{e}");
    assert!(err("version = 0").contains("is not a format version"));
    assert!(err("version = \"1\"").contains("is not a format version"));
}

#[test]
fn values_are_range_checked() {
    assert!(err("version = 1\n[output]\nkeep = 0").contains("output.keep"));
    assert!(err("version = 1\n[scan]\nprefix_size = 0").contains("scan.prefix_size"));
    assert!(err("version = 1\n[scan]\nmin_size = -1").contains("negative"));
    assert!(err("version = 1\n[inspect]\nscope = \"some\"").contains("inspect.scope"));
}

#[test]
fn reserved_tables_parse_but_are_refused_when_set() {
    let c = ok("version = 1\n[inspect.magika]\nenabled = true\n[inspect.model]\nenabled = true\n");
    let r = c.reserved();
    assert_eq!(r.len(), 2, "{r:?}");
    assert!(r[0].contains("not available in this version"));
    assert!(Config::default().reserved().is_empty());
}

#[test]
fn temp_limit_is_a_size_with_a_floor() {
    assert_eq!(Config::default().inspect.temp_limit, 64 << 30);
    let t = |v: &str| {
        ok(&format!("version = 1\n[inspect]\ntemp_limit = {v}"))
            .inspect
            .temp_limit
    };
    assert_eq!(t("\"8GiB\""), 8 << 30);
    assert_eq!(t("0"), 0);
    assert_eq!(t("1048576"), 1 << 20);
    // a bare 64 is bytes: surely meant as GiB
    let e = err("version = 1\n[inspect]\ntemp_limit = 64");
    assert!(
        e.contains("inspect.temp_limit") && e.contains("too small"),
        "{e}"
    );
    assert!(err("version = 1\n[inspect]\ntemp_limit = \"lots\"").contains("is not a size"));
    let mut c = Config::default();
    c.apply_set("inspect.temp_limit=\"2GiB\"", Path::new("/"))
        .unwrap();
    assert_eq!(c.inspect.temp_limit, 2 << 30);
    // it changes findings, so it is part of both hashes
    let d = Config::default();
    assert_ne!(c.sha256(), d.sha256());
    assert_ne!(c.inspect_sha256(&[]), d.inspect_sha256(&[]));
}

#[test]
fn yara_table_selects_installed_rule_sets() {
    let d = Config::default();
    assert!(d.inspect.yara.enabled);
    assert!(d.inspect.yara.rulesets.is_empty());
    let c = ok("version = 1\n[inspect.yara]\nenabled = false\nrulesets = [\"signature-base\"]\n");
    assert!(!c.inspect.yara.enabled);
    assert_eq!(c.inspect.yara.rulesets, ["signature-base"]);
    assert!(c.reserved().is_empty());
    assert_ne!(c.inspect_sha256(&[]), d.inspect_sha256(&[]));
    let e = err("version = 1\n[inspect.yara]\nrulesets = [\"../x\"]\n");
    assert!(e.contains("inspect.yara.rulesets"), "{e}");
    let e = err("version = 1\n[inspect.yara]\nrulset = []\n");
    assert!(e.contains("did you mean `inspect.yara.rulesets`"), "{e}");
}

#[test]
fn relative_paths_resolve_against_the_base_and_home() {
    let mut c = ok(
        "version = 1\n[scan]\npaths = [\"pics\", \"./a/./b\", \"/abs\"]\n[output]\nfile = \"out.filia\"\n",
    );
    c.resolve_paths(Path::new("/cfg"));
    assert_eq!(
        c.scan.paths,
        vec![
            PathBuf::from("/cfg/pics"),
            PathBuf::from("/cfg/a/b"),
            PathBuf::from("/abs")
        ]
    );
    assert_eq!(c.output.file, Path::new("/cfg/out.filia"));
    // again: nothing changes
    let before = c.clone();
    c.resolve_paths(Path::new("/elsewhere"));
    assert_eq!(c, before);
    if let Some(home) = home_dir() {
        assert_eq!(
            resolve_path(Path::new("~/x"), Path::new("/cfg")),
            home.join("x")
        );
    }
    let mut c = ok("version = 1\n[output]\nfile = \"-\"\n");
    c.resolve_paths(Path::new("/cfg"));
    assert_eq!(c.output.file, Path::new("-"));
}

#[test]
fn set_overrides_with_toml_values_and_bare_words() {
    let base = Path::new("/here");
    let mut c = Config::default();
    c.apply_set("inspect.enabled=true", base).unwrap();
    c.apply_set("inspect.scope=all", base).unwrap();
    c.apply_set("scan.min_size=1M", base).unwrap();
    c.apply_set("inspect.time_limit=\"2m\"", base).unwrap();
    c.apply_set(r#"scan.exclude=["*.tmp", "cache"]"#, base)
        .unwrap();
    c.apply_set("scan.paths=[\"rel\"]", base).unwrap();
    assert!(c.inspect.enabled);
    assert_eq!(c.inspect.scope, Scope::All);
    assert_eq!(c.scan.min_size, 1 << 20);
    assert_eq!(c.inspect.time_limit, 120);
    assert_eq!(c.scan.exclude, ["*.tmp", "cache"]);
    assert_eq!(c.scan.paths, [PathBuf::from("/here/rel")]);

    let e = c.apply_set("scan.exlude=[]", base).unwrap_err().0;
    assert!(e.contains("did you mean `scan.exclude`"), "{e}");
    let e = c.apply_set("inspect.enabled=maybe", base).unwrap_err().0;
    assert!(
        e.starts_with("--set inspect.enabled=maybe: inspect.enabled:"),
        "{e}"
    );
    assert!(c.apply_set("inspect", base).is_err());
    assert!(c.apply_set("inspect={}", base).is_err());
    assert!(c.apply_set("output.keep=0", base).is_err());
    // a failed --set changes nothing
    assert!(c.inspect.enabled);
}

#[test]
fn precedence_defaults_file_set_and_lists_replace() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("c.toml");
    std::fs::write(
        &f,
        "version = 1\n[scan]\npaths = [\"a\"]\nexclude = [\"x\", \"y\"]\nmin_size = 10\n[inspect]\nenabled = true\n",
    )
    .unwrap();
    let (mut c, sha) = load_file(&f).unwrap();
    assert_eq!(sha.len(), 64);
    // file over defaults; relative to the file's folder
    assert_eq!(c.scan.paths, [dir.path().join("a")]);
    assert_eq!(c.scan.min_size, 10);
    assert_eq!(c.output.file, dir.path().join(DEFAULT_OUTPUT));
    assert_eq!(c.scan.prefix_size, filia_core::DEFAULT_PREFIX_SIZE);
    // --set over the file; lists are replaced, not merged
    c.apply_set("scan.exclude=[\"z\"]", Path::new("/cwd"))
        .unwrap();
    c.apply_set("scan.min_size=20", Path::new("/cwd")).unwrap();
    assert_eq!(c.scan.exclude, ["z"]);
    assert_eq!(c.scan.min_size, 20);
    assert!(c.inspect.enabled);
}

#[test]
fn hashes_ignore_order_comments_output_and_performance() {
    let a = ok("version = 1\n[scan]\nexclude = [\"x\"]\nmin_size = 1\n[inspect]\nenabled = true\n");
    let b = ok(
        "# a comment\nversion = 1\n[inspect]\nenabled = true # on\n[scan]\nmin_size = \"1\"\nexclude = [\"x\"]\n[performance]\nthreads = 8\n[output]\nfile = \"other.filia\"\nkeep = 5\n",
    );
    assert_eq!(a.sha256(), b.sha256());
    assert_eq!(
        a.inspect_sha256(&["media".into()]),
        b.inspect_sha256(&["media".into()])
    );
    let c = ok("version = 1\n[scan]\nexclude = [\"x\"]\nmin_size = 2\n[inspect]\nenabled = true\n");
    assert_ne!(a.sha256(), c.sha256());
    assert_eq!(a.inspect_sha256(&[]), c.inspect_sha256(&[]));
    assert_ne!(a.inspect_sha256(&[]), a.inspect_sha256(&["media".into()]));
    let d = ok(
        "version = 1\n[scan]\nexclude = [\"x\"]\nmin_size = 1\n[inspect]\nenabled = true\nopen_archives = true\n",
    );
    assert_ne!(a.inspect_sha256(&[]), d.inspect_sha256(&[]));
}

#[test]
fn canonical_form_round_trips() {
    let mut c = ok(
        "version = 1\n[scan]\npaths = [\"/p\"]\nmin_size = \"1K\"\n[inspect]\nscope = \"all\"\n",
    );
    c.performance.threads = 3;
    let again = ok(&c.to_toml());
    assert_eq!(again, c);
}

/// The configuration of a preset, as the built-in defaults with its keys.
fn preset_config(p: Preset) -> Config {
    let mut c = Config::default();
    match p {
        Preset::Duplicates => c.inspect.enabled = false,
        Preset::Static => c.inspect.enabled = true,
        Preset::Thorough => {
            c.inspect.enabled = true;
            c.inspect.scope = Scope::All;
            c.inspect.open_archives = true;
        }
        Preset::Analysis => {
            c.inspect.enabled = true;
            c.inspect.scope = Scope::Content;
            c.inspect.open_archives = true;
            c.sandbox.enabled = true;
            c.sandbox.select = SandboxSelect::InScope;
            c.sandbox.max_time = 8 * 3600;
            c.sandbox.engine = "vm".into();
            c.sandbox.watermark = SandboxWatermark::Onnx;
            c.sandbox.analyses = vec!["auto".into()];
        }
    }
    c
}

#[test]
fn templates_parse_and_differ_from_the_defaults_only_by_the_preset() {
    for p in Preset::ALL {
        let t = template(p);
        assert_eq!(ok(&t), preset_config(p), "{p:?}");
        assert!(!t.contains("{{"), "{p:?}");
        assert!(t.contains(&format!("(profile {})", p.as_str())));
        // the comments stay aligned
        for l in t
            .lines()
            .filter(|l| l.starts_with("max_time") || l.starts_with("engine"))
        {
            assert_eq!(l.find('#'), Some(32), "{l}");
        }
    }
    assert_eq!(Preset::default(), Preset::Analysis);
}

#[test]
fn the_analysis_profile_is_the_one_of_the_review() {
    let c = preset_config(Preset::Analysis);
    let (i, s) = (&c.inspect, &c.sandbox);
    assert!(i.enabled && i.open_archives && i.yara.enabled);
    assert_eq!(i.scope, Scope::Content);
    assert_eq!((i.time_limit, i.temp_limit), (300, 64 << 30));
    assert!(s.enabled && !s.allow_shared_kernel);
    assert_eq!(s.select, SandboxSelect::InScope);
    assert_eq!(s.max_time, 8 * 3600);
    assert_eq!((s.engine.as_str(), s.runtime.as_str()), ("vm", "auto"));
    assert_eq!(s.parallel, 0);
    assert!(!c.serve.enabled);
    // and the starter file of `config init` says the same
    let text = starter(&Starter::default());
    assert_eq!(ok(&text), c, "{text}");
}

#[test]
fn the_starter_file_is_short_and_holds_the_answers() {
    // the suggestions: the analysis profile, short
    let text = starter(&Starter::default());
    assert!(text.lines().count() < 45, "{text}");
    assert_eq!(ok(&text), preset_config(Preset::Analysis));
    for p in Preset::ALL {
        let s = Starter {
            preset: p,
            ..Starter::default()
        };
        assert_eq!(ok(&starter(&s)), preset_config(p), "{p:?}");
    }
    let mut want = Config::default();
    want.inspect.enabled = true;
    // every answer, and paths that need quoting
    let s = Starter {
        paths: vec![
            "~/Pictures".into(),
            r"C:\Users\me\Fotos".into(),
            "it's \"here\"".into(),
        ],
        preset: Preset::Thorough,
        output: "photos.filia".into(),
        serve: true,
        android: false,
    };
    let text = starter(&s);
    assert!(text.contains(r"'C:\Users\me\Fotos'"), "{text}");
    let c = ok(&text);
    want.scan.paths = vec![
        "~/Pictures".into(),
        r"C:\Users\me\Fotos".into(),
        "it's \"here\"".into(),
    ];
    want.inspect.scope = Scope::All;
    want.inspect.open_archives = true;
    want.output.file = "photos.filia".into();
    want.serve.enabled = true;
    assert_eq!(c, want);
    let d = ok(&starter(&Starter {
        preset: Preset::Duplicates,
        ..Starter::default()
    }));
    assert!(!d.inspect.enabled);
}

/// An installed Android sub-bundle: the analysis profile selects the phone (owner, 2 Jan 2027:
/// on every file, by default, in the background), with no budget of its own.
#[test]
fn the_analysis_profile_selects_android_when_it_is_installed() {
    let c = ok(&starter(&Starter {
        android: true,
        ..Starter::default()
    }));
    assert_eq!(c.sandbox.guests, ["linux", "android"]);
    assert_eq!(c.sandbox.android_max_time, 0);
    let without = ok(&starter(&Starter::default()));
    assert_eq!(without.sandbox.guests, ["linux"]);
    // other profiles have no sandbox, so no phone
    let s = ok(&starter(&Starter {
        android: true,
        preset: Preset::Static,
        ..Starter::default()
    }));
    assert!(!s.sandbox.enabled);
    // the key: a duration, 0 by default, left out of the canonical form while 0
    let t = ok("version = 1\n[sandbox]\nandroid_max_time = \"12h\"\n");
    assert_eq!(t.sandbox.android_max_time, 12 * 3600);
    assert!(!Config::default().to_toml().contains("android_max_time"));
    assert!(t.to_toml().contains("android_max_time"));
    assert_ne!(t.sha256(), Config::default().sha256());
}

#[test]
fn errors_are_worded_for_people() {
    let e = err("version = 1\n[scan]\npaths = \"x\"\n");
    assert!(e.contains("expected a list, e.g. [\"a\", \"b\"]"), "{e}");
    let e = err("version = 1\n[scan]\nfollow_symlinks = \"yes\"\n");
    assert!(e.contains("expected true or false"), "{e}");
    let e = err("version = 1\n[inspect]\nscope = \"everything\"\n");
    assert!(
        e.contains(
            "inspect.scope: \"everything\" is not one of the choices: use one of \"media\", \"content\", \"all\""
        ),
        "{e}"
    );
    let e = err("version = 1\n[serve]\nport = 99999\n");
    assert!(e.contains("a whole number from 0 to 65535"), "{e}");
    // a key above its table
    let e = err("version = 1\npaths = [\"a\"]\n[scan]\n");
    assert!(
        e.contains("unknown key `paths`: `paths` belongs in [scan]"),
        "{e}"
    );
}

#[test]
fn validation_reports_every_problem() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Config::default();
    assert!(c.validate()[0].contains("no folders to scan"));
    c.scan.paths = vec![dir.path().to_path_buf(), dir.path().join("missing")];
    c.scan.exclude = vec!["a[b".into()];
    c.scan.exclude_from = vec![dir.path().join("nope.txt")];
    c.inspect.magika.enabled = true;
    let v = c.validate();
    assert_eq!(v.len(), 3, "{v:?}");
    assert!(v[0].contains("missing does not exist"));
    assert!(v[1].contains("scan.exclude_from: cannot read"));
    assert!(v[2].contains("inspect.magika.enabled"));
    c.scan.exclude_from.clear();
    let v = c.validate();
    assert!(v.iter().any(|m| m.starts_with("scan.exclude:")), "{v:?}");
}

#[test]
fn sandbox_and_serve_defaults() {
    let c = Config::default();
    let s = &c.sandbox;
    assert!(!s.enabled);
    assert_eq!(s.select, SandboxSelect::Suspicious);
    assert_eq!(s.min_severity, MinSeverity::Medium);
    assert!(s.also_rules.is_empty());
    assert_eq!(s.also_signals, DEFAULT_SANDBOX_SIGNALS);
    assert_eq!(s.max_time, 0);
    assert_eq!((s.engine.as_str(), s.runtime.as_str()), ("auto", "auto"));
    assert!(!s.allow_shared_kernel);
    assert_eq!(
        (s.timeout, s.memory.as_str(), s.disk),
        (300, "2g", 20 << 30)
    );
    assert!(!c.serve.enabled);
    assert!(c.serve.bind.is_loopback());
    assert_eq!(c.serve.port, 0);
    assert!(c.serve.open);
    assert!(c.serve.check_dir.as_os_str().is_empty());
    assert!(!c.serve.check_keep);
    assert_eq!(c.serve.check_reserve, 1 << 30);
}

#[test]
fn the_check_work_folder_and_reserve() {
    let c = ok(
        "version = 1\n[serve]\ncheck_dir = \"work\"\ncheck_keep = true\ncheck_reserve = \"2GiB\"\n",
    );
    assert!(c.serve.check_keep);
    assert_eq!(c.serve.check_reserve, 2 << 30);
    assert!(err("version = 1\n[serve]\ncheck_reserve = \"lots\"\n").contains("is not a size"));
    // never inside a scanned folder
    let mut c = Config::default();
    c.scan.paths = vec![PathBuf::from("/data/photos")];
    c.serve.check_dir = PathBuf::from("/data/photos/.filia-check");
    assert!(
        c.check_dir_problem()
            .is_some_and(|p| p.contains("never writes into a scanned tree"))
    );
    assert!(
        c.validate()
            .iter()
            .any(|p| p.starts_with("serve.check_dir"))
    );
    c.serve.check_dir = PathBuf::from("/var/tmp/filia-check");
    assert_eq!(c.check_dir_problem(), None);
    c.serve.check_dir = PathBuf::new();
    assert_eq!(c.check_dir_problem(), None);
    // the work folder does not change results
    let mut d = Config::default();
    d.serve.check_dir = PathBuf::from("/elsewhere");
    d.serve.check_reserve = 5;
    assert_eq!(d.sha256(), Config::default().sha256());
}

#[test]
fn sandbox_and_serve_values_are_checked() {
    for (text, want) in [
        ("[sandbox]\nselect = \"some\"", "sandbox.select"),
        (
            "[sandbox]\nmin_severity = \"critical\"",
            "sandbox.min_severity",
        ),
        (
            "[sandbox]\nengine = \"lxc\"",
            "sandbox.engine: \"lxc\" is not an engine",
        ),
        ("[sandbox]\nruntime = \"\"", "sandbox.runtime"),
        ("[sandbox]\nvm_version = \"../x\"", "sandbox.vm_version"),
        ("[sandbox]\nruntime = \"a b\"", "sandbox.runtime"),
        (
            "[sandbox]\ntools = [\"winrar\"]",
            "sandbox.tools: unknown program \"winrar\"",
        ),
        ("[sandbox]\nalso_rules = [\"*\"]", "sandbox.also_rules"),
        ("[sandbox]\nalso_rules = [\"FM 1\"]", "sandbox.also_rules"),
        ("[sandbox]\ntimeout = 0", "sandbox.timeout"),
        ("[sandbox]\ntimeout = \"forever\"", "is not a duration"),
        ("[sandbox]\nmemory = \"lots\"", "sandbox.memory"),
        ("[sandbox]\nmemory = \"0g\"", "sandbox.memory"),
        ("[sandbox]\ndisk = \"big\"", "is not a size"),
        ("[sandbox]\nmax_time = \"a while\"", "is not a duration"),
        ("[sandbox]\nselect = \"inscope\"", "sandbox.select"),
        (
            "[sandbox]\nalso_signals = [\"a*b*\"]",
            "sandbox.also_signals",
        ),
        ("[sandbox]\nalso_signals = [\"\"]", "sandbox.also_signals"),
        (
            "[sandbox]\nmax_files = 3",
            "unknown key `sandbox.max_files`",
        ),
        (
            "[serve]\nbind = \"0.0.0.0\"",
            "serve.bind: 0.0.0.0 is not a loopback address",
        ),
        ("[serve]\nbind = \"localhost\"", "serve.bind"),
        ("[serve]\nport = 70000", "serve.port"),
    ] {
        let e = err(&format!("version = 1\n{text}\n"));
        assert!(e.contains(want), "{text}: {e}");
    }
    for m in ["none", "2g", "512m", "1024", "2G"] {
        assert!(valid_memory(m), "{m}");
    }
    let mut c = Config::default();
    assert!(
        c.apply_set("serve.bind=\"10.0.0.1\"", Path::new("/"))
            .is_err()
    );
    c.apply_set("sandbox.select=in-scope", Path::new("/"))
        .unwrap();
    assert_eq!(c.sandbox.select, SandboxSelect::InScope);
    c.apply_set("sandbox.max_time=8h", Path::new("/")).unwrap();
    assert_eq!(c.sandbox.max_time, 8 * 3600);
    c.apply_set("sandbox.select=all", Path::new("/")).unwrap();
    assert_eq!(c.sandbox.select, SandboxSelect::All);
    c.apply_set("sandbox.disk=\"2GiB\"", Path::new("/"))
        .unwrap();
    assert_eq!(c.sandbox.disk, 2 << 30);
}

#[test]
fn sandbox_selection_needs_the_static_findings_when_suspicious() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Config::default();
    c.scan.paths = vec![dir.path().to_path_buf()];
    assert!(c.validate().is_empty());
    c.inspect.enabled = false;
    c.sandbox.enabled = true;
    let v = c.validate();
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("needs the static findings"), "{v:?}");
    c.inspect.enabled = true;
    assert!(c.validate().is_empty());
    c.inspect.enabled = false;
    c.sandbox.select = SandboxSelect::All;
    assert!(c.validate().is_empty());
}

#[test]
fn sandbox_selection_by_rules_and_signals() {
    let s = Sandbox::default();
    // no rule ids by default: the archive signals select
    assert!(!s.matches_rule("FM-060"));
    let sig = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    for (signals, want) in [
        (sig(&["container:zip"]), true),
        (sig(&["unpack:closed"]), true),
        (sig(&["disguised:archive"]), true),
        (sig(&["trailing:archive"]), true),
        (sig(&["pdf:embedded-file"]), true),
        (sig(&["pdf:uninspected"]), true),
        (sig(&["disguised:executable"]), false),
        (sig(&["pdf:javascript"]), false),
        (Vec::new(), false),
    ] {
        assert_eq!(s.matches_signals(&signals), want, "{signals:?}");
    }
    let by_id = Sandbox {
        also_rules: vec!["FM-06*".into(), "FM-005".into()],
        ..Sandbox::default()
    };
    for (rule, want) in [
        ("FM-005", true),
        ("FM-063", true),
        ("FM-0", false),
        ("FM-070", false),
        ("XX-001", false),
    ] {
        assert_eq!(by_id.matches_rule(rule), want, "{rule}");
    }
    assert!(wildcard("*:archive", "embedded:archive"));
    assert!(!wildcard("*:archive", "archive"));
    assert!(s.describe_selection().starts_with(
        "suspicious: a static finding of at least medium severity, or of the signals *:archive"
    ));
}

#[test]
fn sandbox_settings_change_the_result_hash_but_serve_does_not() {
    let a = Config::default();
    let mut b = a.clone();
    b.serve.enabled = true;
    b.serve.port = 8080;
    assert_eq!(a.sha256(), b.sha256());
    b.sandbox.enabled = true;
    assert_ne!(a.sha256(), b.sha256());
    // the inspection's findings do not depend on the sandbox
    assert_eq!(a.inspect_sha256(&[]), b.inspect_sha256(&[]));
}

#[test]
fn sizes_and_durations() {
    assert_eq!(parse_size("51200"), Ok(51_200));
    assert_eq!(parse_size("50K"), Ok(51_200));
    assert_eq!(parse_size("50KiB"), Ok(51_200));
    assert_eq!(parse_size("1 MiB"), Ok(1_048_576));
    assert!(parse_size("12 parsecs").is_err());
    assert!(parse_size("-1").is_err());
    assert!(parse_size("99999999999999G").is_err());
    assert_eq!(parse_duration("0"), Ok(0));
    assert_eq!(parse_duration("5m"), Ok(300));
    assert!(parse_duration("5 minutes").is_err());
}

#[test]
fn models_keys_parse_resolve_and_change_the_hash() {
    let c = ok("version = 1\n[inspect]\nmodels = \"b.tar\"\nmodels_manifest = \"m.toml\"");
    assert_eq!(c.inspect.models.as_deref(), Some(Path::new("b.tar")));
    let mut r = c.clone();
    r.resolve_paths(Path::new("/base"));
    assert_eq!(
        r.inspect.models.as_deref(),
        Some(Path::new("/base").join("b.tar").as_path())
    );
    assert_ne!(c.sha256(), Config::default().sha256());
    assert_ne!(c.inspect_sha256(&[]), Config::default().inspect_sha256(&[]));
    // unset: not written, so the hash of a configuration without them is unchanged
    assert!(!Config::default().to_toml().contains("models"));
    // a manifest without models is a problem
    let c = ok("version = 1\n[inspect]\nmodels_manifest = \"m.toml\"");
    assert!(
        c.models_problems()
            .iter()
            .any(|p| p.contains("only used with inspect.models")),
        "{:?}",
        c.models_problems()
    );
}

#[test]
fn android_quiet_keeps_older_hashes_while_standard() {
    let c = Config::default();
    assert!(!c.to_toml().contains("android_quiet"), "{}", c.to_toml());
    let short = ok("version = 1\n[sandbox]\nandroid_quiet = \"short\"");
    assert_eq!(short.sandbox.android_quiet, "short");
    assert_ne!(c.sha256(), short.sha256());
    assert!(err("version = 1\n[sandbox]\nandroid_quiet = \"fast\"").contains("android_quiet"));
}

#[test]
fn the_vm_keys_keep_older_hashes_while_empty() {
    // the canonical form leaves out sandbox.vm_version and vm_scripts while they are empty, so
    // a configuration from before them keeps its config.sha256 (results compare on it)
    let c = Config::default();
    assert!(!c.to_toml().contains("vm_version"), "{}", c.to_toml());
    let mut d = c.clone();
    d.sandbox.vm_version = "0.1".into();
    assert_ne!(c.sha256(), d.sha256());
    assert!(
        ok("version = 1\n[sandbox]\nengine = \"vm\"\nvm_version = \"0.1\"")
            .sandbox
            .engine
            == "vm"
    );
}

#[test]
fn the_static_profile_is_the_default_and_bundle_stays_out_of_the_hash() {
    let c = Config::default();
    assert_eq!(c, preset_config(Preset::Static));
    // [bundle] is not written while it has its defaults, and never counts in the hash
    assert!(!c.to_toml().contains("[bundle]"));
    let mut b = c.clone();
    b.bundle.models = vec!["m6-jpeg-stego".into()];
    assert!(b.to_toml().contains("[bundle]"));
    assert_eq!(b.sha256(), c.sha256());
    assert_eq!(ok(&b.to_toml()), b);
    let base = Path::new("/base");
    let mut d = Config::default();
    d.apply_set("bundle.manifest=models/m6/manifest.toml", base)
        .unwrap();
    assert_eq!(
        d.bundle.manifest,
        Path::new("/base/models/m6/manifest.toml")
    );
    assert!(d.apply_set("bundle.models=[\"../x\"]", base).is_err());
}

#[test]
fn settings_whose_meaning_changed_are_named() {
    let w = changed_meaning("version = 1\n[scan]\npaths = []\n");
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("inspect.enabled is not set"), "{w:?}");
    assert!(changed_meaning("version = 1\n[inspect]\nenabled = false\n").is_empty());
    // what config init writes is explicit
    for p in Preset::ALL {
        let t = starter(&Starter {
            preset: p,
            ..Starter::default()
        });
        assert!(changed_meaning(&t).is_empty(), "{p:?}");
        assert!(changed_meaning(&template(p)).is_empty(), "{p:?}");
    }
}

#[test]
fn analyses_are_checked() {
    let base = Path::new("/");
    let mut c = Config::default();
    assert!(c.apply_set("sandbox.analyses=[\"nope\"]", base).is_err());
    c.apply_set("sandbox.analyses=[\"watermark\", \"audio\"]", base)
        .unwrap();
    // off: nothing to say
    assert!(c.sandbox.analysis_problems().is_empty());
    c.sandbox.enabled = true;
    let p = c.sandbox.analysis_problems();
    assert!(
        p.iter().any(|l| l.contains("only in the VM sandbox")),
        "{p:?}"
    );
    c.sandbox.engine = "vm".into();
    let p = c.sandbox.analysis_problems();
    assert!(p.iter().any(|l| l.contains("watermark runtime")), "{p:?}");
    c.sandbox.watermark = SandboxWatermark::Onnx;
    assert!(c.sandbox.analysis_problems().is_empty());
    // "auto" takes what is installed, never a problem
    c.sandbox.analyses = vec!["auto".into()];
    c.sandbox.watermark = SandboxWatermark::Off;
    assert!(c.sandbox.analysis_problems().is_empty());
    // empty: left out of the canonical form, so older results keep their hash
    let d = Config::default();
    assert!(!d.to_toml().contains("analyses"));
}

#[test]
fn bundle_manifests_add_and_the_old_key_is_named() {
    let c = ok("version = 1\n[bundle]\nmanifest = \"/m/a.toml\"\nmanifests = [\"/m/b.toml\"]\n");
    assert_eq!(
        c.bundle.manifest_files(),
        [PathBuf::from("/m/b.toml"), PathBuf::from("/m/a.toml")]
    );
    assert!(c.bundle.builtin);
    let w = changed_meaning(
        "version = 1\n[inspect]\nenabled = true\n[bundle]\nmanifest = \"a.toml\"\n",
    );
    assert!(
        w.iter().any(|l| l.contains("bundle.manifest is the old")),
        "{w:?}"
    );
    assert!(!Config::default().to_toml().contains("builtin"));
}
