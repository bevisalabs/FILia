//! `filia sandbox` outside Linux: the sandbox (deep analysis) runs on Linux
//! only. Duplicate finding and the static checks work everywhere.

use anyhow::{Result, bail};

/// The message for every sandbox use outside Linux.
pub const LINUX_ONLY: &str = "the sandbox (deep analysis) runs on Linux only; \
    duplicate finding and the static checks work on this system too";

#[derive(clap::Args)]
pub struct SandboxArgs {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
    _rest: Vec<String>,
}

pub fn sandbox(_: SandboxArgs) -> Result<()> {
    bail!("{LINUX_ONLY}")
}

/// Phase 5 outside Linux: never set up, so the selection is recorded with
/// status `not-run` and nothing is opened.
pub enum SandboxRunner {}

impl crate::phase5::Runner for SandboxRunner {
    fn name(&self) -> String {
        match *self {}
    }
    fn run(
        &self,
        _: &[(filia_core::FileId, std::path::PathBuf)],
        _: Option<std::time::Instant>,
        _: &(dyn Fn(&crate::phase5::Opened) + Sync),
    ) -> Vec<crate::phase5::Opened> {
        match *self {}
    }
}

pub fn runner(_: &filia_config::Sandbox) -> Result<SandboxRunner, String> {
    Err(LINUX_ONLY.to_string())
}

/// [`runner`] with the setup's `[performance]`: the sandbox needs Linux.
pub fn runner_with(
    s: &filia_config::Sandbox,
    _: &filia_config::Performance,
) -> Result<SandboxRunner, String> {
    runner(s)
}

impl SandboxRunner {
    pub fn without_android(&self) -> SandboxRunner {
        match *self {}
    }
    pub fn android_only(&self) -> Option<SandboxRunner> {
        match *self {}
    }
}

/// No phone outside Linux.
pub fn android_installed() -> bool {
    false
}

/// Nothing to clean up: no sandbox containers outside Linux.
pub fn remove_containers_on_interrupt() {}

/// `filia bundle` outside Linux: the sandbox parts need Linux.
pub fn prepare_sub_bundles(
    _: &filia_config::Sandbox,
    _: Option<&std::path::Path>,
    _: &std::path::Path,
    _: &str,
) -> Result<Vec<std::path::PathBuf>> {
    bail!("{LINUX_ONLY}")
}

pub fn sub_bundle_name(guest: &str, version: &str) -> String {
    let head = if guest == "android" { "android" } else { "vm" };
    format!("filia-sandbox-{head}-{version}.tar")
}

pub fn install_sub_bundle(
    _: &filia_config::Sandbox,
    _: &std::path::Path,
    _: bool,
    _: bool,
) -> Result<()> {
    bail!("{LINUX_ONLY}")
}

pub fn learn_baseline(_: &filia_config::Sandbox, _: u32) -> Result<()> {
    bail!("{LINUX_ONLY}")
}

pub fn check_ready(_: &filia_config::Sandbox) -> Result<bool> {
    println!("Sandbox:  {LINUX_ONLY}");
    Ok(false)
}

pub fn scripts_folder(_: &filia_config::Sandbox) -> Result<std::path::PathBuf> {
    bail!("{LINUX_ONLY}")
}

pub fn clean(_: &filia_config::Sandbox) -> Result<()> {
    bail!("{LINUX_ONLY}")
}

pub fn learn_android_baseline(
    _: &filia_config::Sandbox,
    _: Option<&std::path::Path>,
    _: u32,
) -> Result<()> {
    bail!("{LINUX_ONLY}")
}

/// `filia dev sandbox-run` outside Linux.
#[derive(clap::Args)]
pub struct OpenArgs {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
    _rest: Vec<String>,
}

pub fn open(_: OpenArgs) -> Result<()> {
    bail!("{LINUX_ONLY}")
}
