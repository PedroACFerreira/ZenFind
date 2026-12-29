//! The `zf`, `zfd` and `zf-shim` command lines. The `zf` binary holds all three and picks one by the
//! name it is started as, so an installation needs a single file with links to it.

pub mod common;
mod fd_engine;
mod fd_rules;
mod shim;
mod zfd_cli;

pub use shim::shim_main;
pub use zfd_cli::zfd_main;
