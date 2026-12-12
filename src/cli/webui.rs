//! `keygent ui` and `keygent passkey add|rm` (SPEC §5.11, ADR 0005, ADR 0034).
//!
//! - `ui` asks the broker to start its console child and opens the browser. Agent-safe: it only shows the real,
//!   passkey-gated console.
//! - `passkey add` needs the passphrase: the CLI proves it to the broker (`proof_c` over the label), which mints a
//!   one-time enrollment link; the browser then creates the passkey and the broker verifies and stores it. Without the
//!   passphrase an agent can't enroll its own authenticator (T2).
//! - `passkey rm` is a direct, passphrase-gated vault write like `rm` (ADR 0012).

use super::Args;
use super::cmds::{audited_commit, unlock};
use super::console::Console;
use crate::broker::webauthn::b64url_encode;
use crate::error::{Error, Result};
use crate::platform;
use crate::proto::frame::ty;
use crate::proto::msg::{self, Class};
use crate::vault::{self, Prev};
use std::io::Write;

fn say(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// Open `url` in the default browser when there is a desktop; otherwise just print it (SSH, WSL, headless).
fn open_browser(url: &str, no_open: bool) {
    say(&format!("keygent: console at {url}"));
    if no_open {
        return;
    }
    #[cfg(target_os = "macos")]
    let opener: Option<&str> = Some("/usr/bin/open");
    #[cfg(not(target_os = "macos"))]
    let opener: Option<&str> = (std::env::var_os("DISPLAY").is_some()
        || std::env::var_os("WAYLAND_DISPLAY").is_some())
    .then_some("xdg-open");
    if let Some(o) = opener {
        let _ = std::process::Command::new(o)
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

pub fn ui(a: Args) -> Result<()> {
    if a.has("--login") {
        // sign in with the passphrase: typed here, in the terminal; the browser only gets a one-time link
        let (port, ticket) = ticket_with_passphrase("console-login", ty::UI_LOGIN)?;
        say("keygent: signing you in — the link works once, for 2 minutes");
        open_browser(
            &format!("http://localhost:{port}/#login={}", b64url_encode(&ticket)),
            a.has("--no-open"),
        );
        return Ok(());
    }
    let d = platform::dirs()?;
    let mut c = super::client::connect(&d, Class::Run)?;
    let f = c.request(ty::UI_LAUNCH, &[])?;
    let (port, _) = msg::decode_launched(&f.payload).map_err(|_| Error::Broker(0))?;
    open_browser(&format!("http://localhost:{port}/"), a.has("--no-open"));
    Ok(())
}

/// Ask for the passphrase, prove it to the broker over `label`, and get back (port, one-time ticket).
fn ticket_with_passphrase(label: &str, frame_ty: u8) -> Result<(u16, [u8; 16])> {
    let d = platform::dirs()?;
    let l = vault::lock(&d)?;
    let mut con = Console::open()?;
    let v = unlock(&mut con, &d, &l)?;
    drop(l);
    let mut c = super::client::connect(&d, Class::Auth)?;
    c.verify_broker(&v.broker_proof(&c.nc, &c.welcome.nonce)?)?;
    let req = msg::encode_enroll(label, None).map_err(|_| Error::Usage("label too long"))?;
    let proof = v.auth_proof(&c.welcome.nonce, &c.nc, &req)?;
    drop(v);
    let payload = msg::encode_enroll(label, Some(&proof)).map_err(|_| Error::Internal(180))?;
    let f = c.request(frame_ty, &payload)?;
    let (port, ticket) = msg::decode_launched(&f.payload).map_err(|_| Error::Broker(0))?;
    let port = u16::try_from(port).map_err(|_| Error::Broker(0))?;
    Ok((port, ticket.ok_or(Error::Broker(0))?))
}

pub fn passkey(a: Args) -> Result<()> {
    match a.pos.first().map(String::as_str) {
        Some("add") if a.pos.len() == 1 => add(&a),
        Some("rm") if a.pos.len() == 2 => rm(a.pos.get(1).map(String::as_str).unwrap_or_default()),
        _ => Err(Error::Usage(
            "keygent passkey add [--label NAME] | passkey rm <label>",
        )),
    }
}

fn add(a: &Args) -> Result<()> {
    let label = a.value("--label").unwrap_or("Touch ID").to_owned();
    if label == "console-login" {
        return Err(Error::Usage("pick another passkey label"));
    }
    let (port, ticket) = ticket_with_passphrase(&label, ty::PASSKEY_ENROLL)?;
    say("keygent: finish in your browser — the link works once, for 5 minutes");
    open_browser(
        &format!("http://localhost:{port}/#enroll={}", b64url_encode(&ticket)),
        a.has("--no-open"),
    );
    Ok(())
}

fn rm(label: &str) -> Result<()> {
    let d = platform::dirs()?;
    let l = vault::lock(&d)?;
    let mut con = Console::open()?;
    let mut v = unlock(&mut con, &d, &l)?;
    let before = v.index.passkeys.len();
    v.index.passkeys.retain(|p| p.label != label);
    if v.index.passkeys.len() == before {
        return Err(Error::NotFound(label.to_owned()));
    }
    audited_commit(&mut v, &d, Prev::Drop, "passkey_rm", &[])?;
    con.say(&format!("keygent: removed passkey '{label}'"));
    Ok(())
}
