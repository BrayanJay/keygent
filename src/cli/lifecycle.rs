//! `keygent shutdown` / `keygent start` and `keygent safeguard` (ADR 0035).
//!
//! - **shutdown** (passphrase): keep the vault, seal the broker and remove keygent's Claude Code hooks (other hooks are
//!   restored in place), so nothing is blocked or wrapped by keygent until `start`. The passphrase is asked because
//!   removing keygent's guards is exactly what an agent must not do on its own (T1; a T2 agent can edit
//!   `settings.json` anyway, ADR 0003).
//! - **start**: reinstall the hooks, then `unseal`.
//! - **safeguard** (emergency wipe for a compromised device): the approval is the OS user-verification prompt (Touch ID
//!   on macOS, raised by keygent's own `__uv` helper — software can't pass it, and a keylogger can't capture it) plus
//!   the typed phrase `ERASE MY VAULT`; the passphrase is the fallback only when no such prompt is available. Then it
//!   seals the broker, overwrites and deletes the device key (crypto-shred: no copy of this vault opens with the
//!   passphrase anywhere), overwrites and deletes the vault and its previous copies and the tripwires, and removes the
//!   hooks. The audit log is kept for investigation unless `--all`. An offline `keygent backup` can still be restored
//!   with the recovery key.

use super::Args;
use super::cmds::unlock;
use super::console::Console;
use crate::error::{Error, Result};
use crate::platform;
use crate::vault::{self, Vault};
use std::io::{Read, Write};
use std::path::Path;

const PHRASE: &str = "ERASE MY VAULT";

pub fn shutdown(a: Args) -> Result<()> {
    if !a.pos.is_empty() {
        return Err(Error::Usage("keygent shutdown"));
    }
    let d = platform::dirs()?;
    let mut con = Console::open()?;
    {
        let l = vault::lock(&d)?;
        let _v = unlock(&mut con, &d, &l)?;
    }
    super::client::seal_if_running(&d)?;
    super::integrate::set_hooks(true)?;
    con.say("keygent: shut down — vault kept, broker sealed, Claude Code hooks removed. Run 'keygent start' to turn it back on");
    Ok(())
}

pub fn start(a: Args) -> Result<()> {
    if !a.pos.is_empty() {
        return Err(Error::Usage("keygent start [--ttl 8h]"));
    }
    super::integrate::set_hooks(false)?;
    super::session::unseal(a)
}

/// Ask keygent's own `__uv` helper for an OS user-verification prompt: `Some(true)` verified, `Some(false)` refused,
/// `None` no prompt available (use the passphrase instead).
fn os_verify(text: &str) -> Option<bool> {
    let exe = std::env::current_exe().ok()?;
    let mut c = std::process::Command::new(exe);
    c.arg("__uv")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut child = c.spawn().ok()?;
    let mut stdin = child.stdin.take()?;
    // zero grant id and key: nothing the helper could approve elsewhere; no session words (this is the terminal)
    stdin
        .write_all(format!("{text}\n{}\n{}\n\n", "0".repeat(32), "0".repeat(64)).as_bytes())
        .ok()?;
    let mut out = child.stdout.take()?;
    let mut b = [0u8; 1];
    let n = out.read(&mut b).ok()?;
    drop(stdin);
    let _ = child.wait();
    match (n, b[0]) {
        (1, b'y') => Some(true),
        (1, b'n') => Some(false),
        _ => None,
    }
}

/// Overwrite a file with zeros, sync, then delete it. Best effort on SSDs and copy-on-write file systems (the
/// crypto-shred of the device key is what makes the vault unreadable, not the overwrite).
fn shred(p: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(p) else {
        return false;
    };
    if meta.is_file()
        && let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(p)
    {
        let zeros = vec![0u8; 64 * 1024];
        let mut left = meta.len();
        while left > 0 {
            let n = usize::try_from(left.min(64 * 1024)).unwrap_or(0);
            if f.write_all(zeros.get(..n).unwrap_or_default()).is_err() {
                break;
            }
            left = left.saturating_sub(u64::try_from(n).unwrap_or(left));
        }
        let _ = f.sync_all();
    }
    std::fs::remove_file(p).is_ok()
}

pub fn safeguard(a: Args) -> Result<()> {
    if !a.pos.is_empty() {
        return Err(Error::Usage("keygent safeguard [--all]"));
    }
    let d = platform::dirs()?;
    if !Vault::exists(&d) {
        return Err(Error::NoVault);
    }
    let mut con = Console::open()?;
    con.say("⚠ keygent safeguard ERASES your vault on this computer: every secret, the device key and the broker state.");
    con.say(
        "  Only an offline backup ('keygent backup') plus your recovery key can bring it back.",
    );
    match os_verify("ERASE your keygent vault on this computer (emergency wipe)") {
        Some(true) => {}
        Some(false) => return Err(Error::Cancelled),
        None => {
            con.say("No Touch ID / OS prompt available — confirm with your passphrase instead.");
            let l = vault::lock(&d)?;
            let _v = unlock(&mut con, &d, &l)?;
        }
    }
    let typed = con.read_line(&format!("Type {PHRASE} to erase now: "))?;
    if typed.trim() != PHRASE {
        return Err(Error::Cancelled);
    }
    // 1. no plaintext left in memory anywhere
    let _ = super::client::seal_if_running(&d);
    // 2. crypto-shred: without the device key no copy of this vault opens with the passphrase
    let mut erased = 0u32;
    erased = erased.saturating_add(u32::from(shred(
        &d.state.join(vault::keystore::PEPPER_FILE),
    )));
    // 3. the vault, its previous copies and the rollback tripwires
    for dir in [&d.data, &d.state] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let is_vault = name.starts_with("vault.kgt");
                let is_tripwire = name.starts_with("tripwire-");
                let is_log = name.starts_with("audit") || name.starts_with("broker.log");
                if is_vault || is_tripwire || (a.has("--all") && is_log) {
                    erased = erased.saturating_add(u32::from(shred(&e.path())));
                }
            }
        }
    }
    // 4. keygent stops wrapping Claude Code (best effort: the wipe already happened)
    let hooks = super::integrate::set_hooks(true).is_ok();
    con.say(&format!(
        "keygent: vault erased ({erased} files){}{}",
        if hooks {
            ", Claude Code hooks removed"
        } else {
            ""
        },
        if a.has("--all") {
            ", audit log erased"
        } else {
            " — audit log kept for investigation"
        }
    ));
    Ok(())
}
