# ADR 0035 — `shutdown` / `start` and `safeguard` (emergency wipe)

- **Status:** accepted (owner request 2026-12-12), built in v0.2.0.
- **Date:** 2026-12-12
- **Verified against:** `tests/lifecycle.rs` (macOS, test-profile with a temp `HOME`); the Touch ID path uses the existing
  `keygent __uv` helper (ADR 0024).

## Context

The owner asked for two commands:

1. **`shutdown`:** keep the vault, stop keygent, and make sure the Claude Code integration and everything else are not
   blocked by keygent.
2. **`safeguard`:** "erase the full vault completely" when the device is suddenly compromised, behind a special
   approval.

Facts that shape the design:

- keygent's effect on Claude Code is its hooks in `~/.claude/settings.json`. `integrate claude --remove` already takes
  them out and restores any chained hooks (lean-ctx) in place.
- The vault opens with the passphrase only together with the device key (`state/device.key`, the SPEC §15 interim
  backend). The recovery-key slot doesn't need it, so an offline backup stays restorable with the recovery key.
- On a compromised machine a keylogger can capture anything typed, including the passphrase. The OS user-verification
  prompt (Touch ID) can't be passed by software (ADR 0024).

## Decision

- **`keygent shutdown`** (passphrase): seal the broker, then remove keygent's Claude Code hooks (`integrate::set_hooks`,
  other hooks restored). The vault is untouched. The passphrase is required because removing keygent's guards is what an
  agent must not do on its own. This is T1: a T2 agent can edit `settings.json` anyway (ADR 0003).
- **`keygent start [--ttl]`:** reinstall the hooks, then `unseal`.
- **`keygent safeguard [--all]`:**
  - **Approval:** the OS prompt raised by keygent's own `__uv` helper (Touch ID or the login password on macOS, the
    fingerprint on Linux), **plus** the typed phrase `ERASE MY VAULT`. The passphrase is asked only when no OS prompt is
    available. It is never asked first, so a keylogger on a compromised machine gets nothing.
  - **Steps:**
    1. Seal the broker, so no plaintext is left in memory.
    2. Overwrite and delete the device key (crypto-shred: no copy of this vault opens with the passphrase anywhere).
    3. Overwrite and delete `vault.kgt*` (current, `.prev`, `.pre-v<N>`) and the rollback tripwires.
    4. Remove keygent's hooks.
    5. With `--all`, also erase the audit log and broker log. Otherwise they're kept for investigation; they hold no
       values.
  - **Afterwards:** an offline `keygent backup` plus the recovery key restores the vault (`restore --new-machine`).

## Consequences

- **T2 misuse:** an agent can't run `shutdown` without the passphrase, and can't run `safeguard` without the human's
  Touch ID or passphrase plus the typed phrase. Destruction needs a human every time.
- Overwriting is best effort on SSDs and copy-on-write file systems. Deleting the device key is what makes the vault
  unreadable.
- `safeguard` writes no audit record, because the audit key is derived from the vault being erased. Its output line is
  the record.
- **Tests:** `tests/lifecycle.rs` covers shutdown with a wrong passphrase (no change), shutdown (hooks gone, broker
  sealed, vault intact), start (hooks back), safeguard refused at the OS prompt or with the wrong phrase (nothing
  erased), safeguard approved (vault, `.prev` and device key gone; unseal fails; no canary on disk) and the passphrase
  fallback.
