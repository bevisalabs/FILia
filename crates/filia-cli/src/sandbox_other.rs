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

/// Nothing to clean up: no sandbox containers outside Linux.
pub fn remove_containers_on_interrupt() {}
