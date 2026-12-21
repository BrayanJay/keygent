//! keygent — sealed secrets broker for AI coding agents. The library holds every module; `main.rs` only installs the
//! panic hook and calls [`run`] (SPEC §4.2). The library exists so the fuzz crate can link the parsers (ADR 0037); its
//! only public items are [`run`] and, with the `fuzz` feature, [`fuzz_api`].

#![forbid(clippy::dbg_macro)]

mod adapter;
#[cfg(unix)]
mod broker;
mod cli;
mod crypto;
mod error;
mod hook;
mod platform;
mod policy;
mod proto;
mod redact;
#[cfg(unix)]
mod ui;
mod vault;

use std::process::ExitCode;

/// Freed heap is wiped before reuse (SPEC §5.4). Declared here, not in `main.rs`, so unit tests and fuzzers run with
/// the same allocator as the shipped binary.
#[global_allocator]
static ALLOC: platform::alloc::ZeroOnFree = platform::alloc::ZeroOnFree;

/// Parse arguments and dispatch a subcommand.
pub fn run() -> ExitCode {
    cli::main()
}

/// Parser entry points for `fuzz/` (ADR 0037). Bytes in, plain data out: no secret type (`Secret`, `Dek`, `Kek`,
/// `Subkey`) is reachable from here. Not built without the `fuzz` feature, so release builds don't contain it.
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub mod fuzz_api {
    pub use crate::hook::json::{Value, parse as hook_json_parse};
    pub use crate::proto::frame::{encode as frame_encode, read as frame_read};
    pub use crate::proto::msg;
    pub use crate::proto::tlv::{Decoder, Endian};
    pub use crate::redact::{MIN_PATTERN, Redactor};
}
