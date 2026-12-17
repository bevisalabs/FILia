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
    assert!(!c.inspect.enabled);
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
[inspect.sandbox]
mode = "off"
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
    // KEYS (used for --set and the messages) matches the structure
    let t = toml::Table::try_from(Config::default()).unwrap();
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
    let e = err("version = 1\n[inspect.sandbox]\nmdoe = \"off\"\n");
    assert!(
        e.contains("unknown key `inspect.sandbox.mdoe` (did you mean `inspect.sandbox.mode`?)"),
        "{e}"
    );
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
    let c = ok(
        "version = 1\n[inspect.yara]\nrulesets = [\"signature-base\"]\n[inspect.sandbox]\nmode = \"gvisor\"\n",
    );
    let r = c.reserved();
    assert_eq!(r.len(), 2, "{r:?}");
    assert!(r[0].contains("not available in this version"));
    assert!(Config::default().reserved().is_empty());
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

#[test]
fn templates_parse_and_differ_from_the_defaults_only_by_the_preset() {
    let d = ok(&template(Preset::Duplicates));
    assert_eq!(d, Config::default());
    let i = ok(&template(Preset::Inspect));
    let mut want = Config::default();
    want.inspect.enabled = true;
    assert_eq!(i, want);
    let t = ok(&template(Preset::Thorough));
    want.inspect.scope = Scope::All;
    want.inspect.open_archives = true;
    assert_eq!(t, want);
    assert!(!template(Preset::Duplicates).contains("{{"));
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
