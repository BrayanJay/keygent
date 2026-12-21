//! keygent — sealed secrets broker for AI coding agents. Installs the panic hook and dispatches (SPEC §4.2); every
//! module lives in the library (`lib.rs`, ADR 0037).

#![forbid(clippy::dbg_macro)]

use std::process::ExitCode;

fn main() -> ExitCode {
    // panic = "abort" in release; the hook prints a fixed string only, never the payload (BUILD_PROMPT §5).
    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        let _ = std::io::Write::write_all(
            &mut std::io::stderr(),
            format!("keygent: internal error at {loc} — run 'keygent doctor'\n").as_bytes(),
        );
    }));
    keygent::run()
}
