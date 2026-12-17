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
