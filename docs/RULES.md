# Detection rules

The rules of the inspection add-on (`inspect.enabled = true`, the default of `filia scan`) live in their own
repository, [FILia-detect](https://github.com/bevisalabs/FILia-detect), which FILia includes as
the git submodule **`detect/`**. There you find:

- the rulesets, one file per category: `rulesets/media/` (`filia-media`, photos, videos, audio,
  PDFs and archives by content; audio since 0.2, category `audio`, FM-140…159) and `rulesets/names/` (`filia-names`, the names of all files);
- the test cases for every rule (`tests/media/`, `tests/names/`);
- the rule format, severity guide and how to add a rule (`docs/FORMAT.md`, `CONTRIBUTING.md`);
- the signals, regions and types FILia produces (`schema/vocabulary.toml`).

## How FILia uses it

**Bundled at build time.** `crates/filia-inspect/build.rs` embeds every ruleset folder under
`detect/rulesets/` into the binary, so FILia runs offline with no rule files next to it. New
rule files or rulesets need no change in FILia's code. Building needs the submodule:

```sh
git clone --recurse-submodules https://github.com/bevisalabs/FILia
# or, in an existing clone:
git submodule update --init
```

**Checked against FILia.** FILia's tests run every test case of the submodule with the real
engine (`crates/filia-inspect/tests/rules.rs`) and compare its vocabulary
(`crates/filia-inspect/src/vocab.rs`) with `schema/vocabulary.toml`. Loading a rule that uses an
unknown signal, region or type fails with a message pointing to `min_filia`.

**Newer rules without a new FILia.** A checkout loaded with `inspect.rules` replaces the bundled
ruleset of the same name:

```sh
git clone https://github.com/bevisalabs/FILia-detect ~/filia-detect
filia rules list --set 'inspect.rules=["~/filia-detect"]'     # "replaces the bundled filia-media@…"
filia rules test ~/filia-detect --set 'inspect.rules=["~/filia-detect"]'   # run its test cases
filia scan ~/Pictures --set inspect.enabled=true --set 'inspect.rules=["~/filia-detect"]' -o photos.filia
```

or once in the configuration file:

```toml
[inspect]
enabled = true
rules = ["~/filia-detect"]
```

`inspect.rules` (read by `scan`, `inspect`, `rules`, `bench` and `features`) takes a checkout of
FILia-detect, a ruleset folder (with `ruleset.toml`), a folder of single-file rulesets, or one
`.toml` file. A ruleset declares the oldest FILia it works with (`min_filia`); an older FILia
refuses it with a clear message.

## Updating the bundled rules

```sh
git -C detect pull origin dev
cargo test -p filia-inspect        # every test case with the real engine
git add detect && git commit -m "Rules: filia-media <version>"
```

## GitHub workflows

FILia-detect is private, so the workflows read it with a deploy key
(`.github/actions/rules`): add a read-only deploy key to FILia-detect and its private key to
FILia's Actions secrets as `FILIA_DETECT_DEPLOY_KEY`. If FILia-detect becomes public, the key is
no longer needed.

## File names (`filia-names`)

With the inspection on, FILia checks the **name of every file**, including the files inside archives;
content is checked for photos, videos, audio files, PDFs and archives (or every file with `inspect.scope = "all"`).
`crates/filia-inspect/src/names.rs` gathers the facts and leaves the judgement to the rules:

- **bash's view** (brush-parser): `name:shell-substitution`, `-chain`, `-pipe`, `-redirect`,
  `-expansion`, `-background`, `-ansi-c`, and a `shell` region with one line per command bash
  would run, so rules match command words (`rm`, `curl`) rather than characters;
- **Unicode** (unicode-security, UTS #39; unicode-normalization): `name:mixed-script`,
  `name:confusable` (with the plain name it imitates), `name:hidden-text` (decoded tag
  characters), `name:compat-form` and a `name` region with the NFKC form without invisible
  characters; `name:invalid-utf8`.

Everything FILia prints about a file name shows control, direction and invisible characters
as `<U+XXXX>`, so hostile names can't rewrite the terminal. About 10 µs per name on one core.
