# The local CI image (`filia-ci:local`): the Rust toolchain CI runs (CI takes the current stable
# release: raise the tag below when a new one comes out, clippy adds lints with every release), rustfmt and clippy, and what the
# tests need besides cargo: a C toolchain (zstd, SQLite), util-linux (flock, setpriv for
# crates/filia-sandbox/tests/vm_fake.rs), Python 3.11+ (the report scripts' tests), ffmpeg
# (tests/watermark_scripts.rs: audio-one on generated videos), and the awks analysis hosts may
# have (crates/filia-sandbox/tests/report_scripts.rs runs the report scripts under each: mawk is
# Debian's default, gawk Arch's, busybox awk Alpine's, original-awk the BSDs' and macOS').
#   docker build -t filia-ci:local packaging/ci
#   W=$PWD; docker run --rm --user $(id -u):$(id -g) -v $W:$W -w $W \
#     -v ~/.cargo/registry:/cargo/registry -v ~/.cargo/git:/cargo/git -e CARGO_HOME=/cargo \
#     -e HOME=/tmp filia-ci:local bash -c 'cargo fmt --all --check && cargo clippy --all-targets -- -D warnings && cargo test --all'
FROM rust:1.101-trixie
RUN rustup component add rustfmt clippy \
 && apt-get update \
 && apt-get install -y --no-install-recommends util-linux python3 ffmpeg \
      mawk gawk busybox original-awk \
 && rm -rf /var/lib/apt/lists/*
ENV FILIA_REQUIRE_AWKS="mawk gawk busybox original-awk"
ENV PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
