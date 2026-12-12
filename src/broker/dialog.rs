//! Native value windows for the web console (ADR 0034): the browser never sees a value.
//!
//! - **macOS:** Apple's `/usr/bin/osascript` (fixed path, empty environment) shows a standard dialog. The script — and
//!   with it the value — goes over **stdin**, never argv, so `ps` can't show it. Viewing uses a copyable field and
//!   closes itself after 30 s; entry uses a hidden (secure) field and gives up after 2 minutes. Its stdout is read only
//!   for entry; for viewing it goes to /dev/null (osascript echoes the field there).
//! - **Every window shows the session words**, printed only in the human's terminal at unseal, so a look-alike window
//!   raised by another process can be recognized (T2 phishing, ADR 0025).
//! - **One window at a time**; a second request fails instead of stacking dialogs (prompt fatigue).
//! - **Linux / other:** not available yet — fails closed with a one-line message pointing at the terminal commands.
//!
//! Residual (T3): a same-user process with Screen Recording permission can capture the view window, as it could the
//! terminal for `keygent reveal`.

use super::Shared;
use crate::crypto::Secret;
use crate::error::{Error, Result};
use std::sync::atomic::{AtomicBool, Ordering};

static OPEN: AtomicBool = AtomicBool::new(false);

/// Holds the one-window slot; released on drop.
struct Slot;
impl Slot {
    fn take() -> Result<Slot> {
        if OPEN.swap(true, Ordering::SeqCst) {
            return Err(Error::Usage(
                "another keygent window is already open — finish it first",
            ));
        }
        Ok(Slot)
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        OPEN.store(false, Ordering::SeqCst);
    }
}

/// Show `value` in a native window (returns once the window is up; it closes itself).
pub fn show(shared: &Shared, handle: &str, value: Secret) -> Result<()> {
    imp::show(shared, handle, value)
}

/// Ask for a value in a native window with a hidden field. `rotate` changes the wording.
pub fn ask(shared: &Shared, handle: &str, rotate: bool) -> Result<Secret> {
    imp::ask(shared, handle, rotate)
}

/// AppleScript string literal body: escape `\` and `"`. Values with NUL or invalid UTF-8 aren't shown here.
#[cfg_attr(
    not(target_os = "macos"),
    allow(dead_code, reason = "used by the macOS dialogs")
)]
fn applescript_quote(s: &str) -> Option<String> {
    if s.contains('\0') {
        return None;
    }
    let mut o = String::with_capacity(s.len().saturating_add(8));
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            c => o.push(c),
        }
    }
    Some(o)
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{Error, Result, Secret, Shared, Slot, applescript_quote};
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    const OSASCRIPT: &str = "/usr/bin/osascript";

    fn words_line(shared: &Shared) -> String {
        if shared.words.is_empty() {
            String::new()
        } else {
            format!(
                "\\n\\nSession words: {}\\nClose this window if they don't match the ones in your terminal.",
                shared.words
            )
        }
    }

    fn spawn(script: &[u8], want_stdout: bool) -> Result<std::process::Child> {
        let mut child = Command::new(OSASCRIPT)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(if want_stdout {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(Stdio::null())
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or(Error::Internal(170))?;
        stdin.write_all(script)?;
        drop(stdin); // EOF: osascript runs the script
        Ok(child)
    }

    /// Wait at most `limit`, then kill (a stuck dialog can't hold the slot forever).
    fn wait(child: &mut std::process::Child, limit: Duration) -> bool {
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(st)) => return st.success(),
                Ok(None) if start.elapsed() < limit => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
            }
        }
    }

    pub fn show(shared: &Shared, handle: &str, value: Secret) -> Result<()> {
        let slot = Slot::take()?;
        let text = std::str::from_utf8(value.expose())
            .ok()
            .and_then(applescript_quote)
            .ok_or(Error::Usage(
                "this value isn't plain text — use 'keygent reveal' in the terminal",
            ))?;
        let text = Zeroizing::new(text);
        let script = Zeroizing::new(format!(
            "activate\ndisplay dialog \"Value of {h}{w}\" with title \"keygent\" default answer \"{v}\" buttons {{\"Done\"}} default button \"Done\" giving up after 30 with icon caution\n",
            h = applescript_quote(handle).unwrap_or_default(),
            w = words_line(shared),
            v = text.as_str(),
        ));
        drop(value);
        let mut child = spawn(script.as_bytes(), false)?;
        drop(script);
        drop(text);
        // the window stays up on its own; free the slot when it closes
        std::thread::spawn(move || {
            let _slot = slot;
            wait(&mut child, Duration::from_secs(45));
        });
        Ok(())
    }

    pub fn ask(shared: &Shared, handle: &str, rotate: bool) -> Result<Secret> {
        let _slot = Slot::take()?;
        let prompt = if rotate {
            format!(
                "New value for {} (the old one can be restored for 24 h)",
                applescript_quote(handle).unwrap_or_default()
            )
        } else {
            format!(
                "Value for {}",
                applescript_quote(handle).unwrap_or_default()
            )
        };
        let script = format!(
            "activate\nset r to display dialog \"{prompt}{w}\" with title \"keygent\" default answer \"\" with hidden answer buttons {{\"Cancel\", \"Save\"}} default button \"Save\" cancel button \"Cancel\" giving up after 120 with icon note\nif gave up of r then error number -128\nreturn text returned of r\n",
            w = words_line(shared),
        );
        let mut child = spawn(script.as_bytes(), true)?;
        let mut out = child.stdout.take().ok_or(Error::Internal(171))?;
        let reader = std::thread::spawn(move || {
            let mut buf = Zeroizing::new(Vec::new());
            // 64 KiB value cap + newline; anything longer is refused below
            let _ = (&mut out).take(64 * 1024 + 2).read_to_end(&mut buf);
            buf
        });
        let ok = wait(&mut child, Duration::from_secs(150));
        let mut buf = reader.join().map_err(|_| Error::Internal(172))?;
        if !ok {
            return Err(Error::Cancelled);
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        if buf.is_empty() {
            return Err(Error::Cancelled);
        }
        if buf.len() > 64 * 1024 {
            return Err(Error::TooLarge("64 KiB"));
        }
        Ok(Secret::from_slice(&buf))
    }
}

/// Linux: a `pinentry` window from a fixed, ownership-checked path (the same one the approval dialog uses, ADR 0025),
/// in the desktop session the broker was unsealed from. The value goes over pinentry's stdin/stdout, never argv.
#[cfg(target_os = "linux")]
mod imp {
    use super::{Error, Result, Secret, Shared, Slot};
    use crate::cli::uv_linux;

    const NO_DESKTOP: &str =
        "no desktop dialog available here — use 'keygent add' / 'keygent reveal' in the terminal";

    pub fn show(shared: &Shared, handle: &str, value: Secret) -> Result<()> {
        let slot = Slot::take()?;
        let text = zeroize::Zeroizing::new(format!(
            "Value of {handle}:\n\n{}",
            std::str::from_utf8(value.expose()).map_err(|_| Error::Usage(
                "this value isn't plain text — use 'keygent reveal' in the terminal"
            ))?
        ));
        drop(value);
        if shared.gui_env.is_empty() {
            return Err(Error::Usage(NO_DESKTOP));
        }
        let env = shared.gui_env.clone();
        let words = shared.words.clone();
        // the window stays up until closed; free the slot then
        std::thread::spawn(move || {
            let _slot = slot;
            uv_linux::console_show(&env, &text, &words);
        });
        Ok(())
    }

    pub fn ask(shared: &Shared, handle: &str, rotate: bool) -> Result<Secret> {
        let _slot = Slot::take()?;
        if shared.gui_env.is_empty() {
            return Err(Error::Usage(NO_DESKTOP));
        }
        let prompt = if rotate {
            format!("New value for {handle} (the old one can be restored for 24 h)")
        } else {
            format!("Value for {handle}")
        };
        uv_linux::console_ask(&shared.gui_env, &prompt, &shared.words).ok_or(Error::Cancelled)
    }
}

/// Windows and other systems: the platform layer isn't built yet (ADR 0010); terminal commands only.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod imp {
    use super::{Error, Result, Secret, Shared};

    const MSG: &str = "native value windows aren't available on this system yet — use 'keygent add' / 'keygent reveal'";

    pub fn show(_: &Shared, _: &str, _: Secret) -> Result<()> {
        Err(Error::Usage(MSG))
    }
    pub fn ask(_: &Shared, _: &str, _: bool) -> Result<Secret> {
        Err(Error::Usage(MSG))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing, reason = "test code")]
    use super::*;

    #[test]
    fn quoting_escapes_and_refuses_nul() {
        assert_eq!(applescript_quote(r#"a"b\c"#).as_deref(), Some(r#"a\"b\\c"#));
        assert_eq!(applescript_quote("a\0b"), None);
        // an injected `"` can't close the string literal early: every quote in the output is escaped
        let q = applescript_quote("x\" & do shell script \"id\\").unwrap_or_default();
        let b = q.as_bytes();
        for (i, &c) in b.iter().enumerate() {
            if c == b'"' {
                // preceded by an odd run of backslashes = escaped
                let run = b[..i].iter().rev().take_while(|&&x| x == b'\\').count();
                assert!(run % 2 == 1, "unescaped quote at {i} in {q}");
            }
        }
        assert!(q.ends_with("\\\\"), "a trailing backslash is escaped too");
    }

    #[test]
    fn one_window_at_a_time() {
        let a = Slot::take().unwrap_or_else(|_| panic!("first slot"));
        assert!(Slot::take().is_err());
        drop(a);
        assert!(Slot::take().is_ok());
    }
}
