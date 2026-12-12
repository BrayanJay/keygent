# ADR 0034 — Web console: front-end build, ES256 via ring, values only in native dialogs

- **Status:** accepted (owner decisions 2026-12-12), built in v0.2.0 (see "As built"). Amends [ADR 0005](0005-web-console.md), [ADR 0015](0015-phase2-m4-audit-rules-trust-capture.md) and SPEC §5.5.1 / §5.11.
- **Date:** 2026-12-12
- **Verified against:** design only. WebAuthn on `http://localhost` is pending [spike 09](../spikes/09-webauthn-localhost.md).
  Tailwind CSS v4 standalone CLI and ring 0.17 (already in `Cargo.lock` through rustls) are measured during the build.

## Context

Phase 4 builds the console that ADR 0005 designed. The owner asked for four things:

1. Tailwind CSS with the shadcn/ui look, small and fast to load, responsive, modern, in color.
2. A secure way to check passkey signatures.
3. After signing in, to **add, delete and view** secrets from the console.
4. "Security is priority 1": nothing may leak from the browser side or through extensions.

Facts that constrain this:

- **shadcn/ui** is a set of React and Radix components, so it needs a React runtime and an npm toolchain. The console is the display
  the human trusts when approving (ADR 0005). Every build dependency can change what that display shows.
- **A web page can't hide anything from a browser extension** that has access to `localhost`, and many request access to every site.
  Such an extension can read the DOM and every keystroke. CSP, `autocomplete=off` and masked fields don't stop it. So a value or
  passphrase that enters the page can't be guaranteed to stay private (T3).
- ADR 0005 bans reveal and value entry in the console for exactly this reason. SPEC §5.5.1 allows reveal only after a fresh passphrase.
- The broker already raises native dialogs outside the browser: `keygent __uv` uses LocalAuthentication on macOS (ADR 0024) and
  `pinentry` on Linux (ADR 0025). Both show the **session words**, which are printed only in the human's terminal at unseal, so a
  fake dialog can be recognized.
- Checking a P-256 ECDSA signature only involves public data (public key, signed bytes, signature), so the check doesn't need to be
  constant-time. `ring` already ships in the binary through rustls, and `p256` isn't a dependency yet.

## Options

1. **Front end:** (a) real shadcn/ui with React and Vite; (b) Tailwind compiled to plain CSS, with shadcn's design tokens and component
   styles rebuilt as plain HTML and a few KB of vanilla JS. Webpack is not a candidate: Vite and esbuild produce smaller output, and
   (b) needs no bundler at all.
2. **ES256:** (a) `p256` (RustCrypto, +48.3 KB per spike 03, more than the 45,592 B x86_64-musl has left under the hard cap, DEPENDENCIES.md); (b) `ring` (already linked, close to 0 KB, BoringSSL-derived and widely audited).
3. **Values in the console:** (a) typed and shown in the page; (b) shown and entered in **native dialogs raised by the broker**, so the
   value never enters the browser; (c) terminal only.

## Decision

**1b, 2b, 3b.**

- **Front end.** Tailwind CSS v4 through its **standalone CLI**, pinned by version and SHA-256, so the build needs no Node or npm.
  shadcn's design tokens (colors as CSS variables, radius, light and dark themes) and component styles (button, card, badge, table,
  dialog, toast) are rebuilt with Tailwind classes and plain HTML. A small vanilla-JS module handles the passkey flow and the API calls.
  The compiled CSS, HTML and JS are embedded in `keygent-ui`, with nothing loaded from a CDN. Target: **≤ 25 KB compressed** in total.
  The layout is responsive from 360 px phones to desktop. Dark mode follows the system setting.
- **ES256 via `ring`.** `ring::signature::ECDSA_P256_SHA256_ASN1` verifies assertion signatures in the broker. This is a documented
  exception to "RustCrypto only" (SPEC §4 crypto list, AGENTS.md). Reason: ring is already in the binary and audited, so this adds no
  new crypto code. The rest of ADR 0005's checks are unchanged: UP and UV flags required, origin bound to the live `keygent-ui` child,
  single-use 60 s challenges `H(nonce ‖ action ‖ handle ‖ params)`, and the sign counter checked when it isn't zero.
- **Sign-in is passkey only** (Touch ID / platform authenticator). A passphrase is never typed into the browser. Enrollment stays as in
  ADR 0005: `keygent passkey add` needs a passphrase proof in the terminal.
- **Add, view and delete from the console. Values never enter the browser.**
  - **Delete:** a per-action passkey assertion (`rm`, handle) in the page. This amends SPEC §5.5.1, where `rm` needed the passphrase;
    the assertion is checked by the broker, bound to the action, and single-use.
  - **Add / rotate:** a per-action assertion. Then the broker raises a **native entry dialog** outside the browser: on macOS a
    secure text field (`NSSecureTextField`, which turns on the system's secure keyboard input); on Linux `pinentry` (`GETPIN`). The
    dialog shows the handle and the session words. The value goes from the dialog helper to the broker over the pipe the broker created,
    and is stored exactly as with `keygent add` (same limits and strength check). The page only learns "added".
  - **View:** a per-action assertion (`reveal`, handle). Then the broker shows the value in a **native dialog** with the session words,
    which closes itself after 30 s. The value goes to the helper over its stdin pipe, never through argv or the page. This amends
    SPEC §5.5.1 "reveal: fresh passphrase only, never console": the passkey assertion is an approval the broker observes, and the value
    still never passes through the browser. The terminal `keygent reveal` keeps its passphrase rule.
- **Plaintext boundary.** The dialog helper (`keygent __uv`, in `cli/`) handles a value only inside the entry and view routines. This
  extends the existing "`cli/` during auth" exception (SPEC §4.2) and is enforced by `preflight.sh` with a per-function allowlist.

## Consequences

- **Security, by tier:**
  - **T1/T2:** an agent can't sign in. It has no passkey, and enrollment needs the passphrase. A forged request without a valid assertion
    is refused by the broker. Dialogs come only from the broker, and are rate-limited (1 per 30 s, as in ADR 0024).
  - **T2 phishing:** an agent can show a fake "enter value" dialog to collect a secret. The session words are the defence. They're
    shown in every real dialog and the console tells the human to check them.
  - **T3:** a same-user process with Screen Recording permission can capture the view dialog. Code injected into the helper can read the
    value. This is the same residual as terminal reveal, documented in THREATS.
  - **Browser and extensions:** never see values or the passphrase. They see metadata only: handle names, descriptions, hosts, modes
    and audit entries. ADR 0005's protections stay: header token instead of cookies, CSP `default-src 'self'`, `no-store`, and Host
    and Origin checks.
- **Size:** ring adds about 0 KB to `keygent`. The UI assets live in `keygent-ui` (a separate binary with its own ≤ 3 MB budget). The
  native dialogs reuse the dlopen pattern of the existing `__uv` helper, with no new crate.
- **Build:** the release pipeline downloads the pinned Tailwind CLI, checks its hash and compiles the CSS. The compiled CSS is also
  committed, and CI fails if it's out of date, so a build from source doesn't need the CLI.
- **Windows:** console only after the Windows platform layer exists (ADR 0010). There, native dialogs would use Windows Hello and
  CredUI.
- **Re-check:** spike 09 results (browsers, UP/UV flags), the size of the embedded assets, and the macOS secure-input behavior in a
  spike before the entry dialog ships.

## As built (v0.2.0, 2026-12-12)

Where the build differs from the decision above, and why:

- **One binary, `keygent __ui`, not a separate `keygent-ui`.** The console server is a hidden subcommand that only the broker
  starts. Install, Homebrew and release stay a single, already-verified binary, so ADR 0005's "replaced UI binary" residual
  (T3) goes away rather than needing a hash pin. The server holds no secret type (`src/ui`, preflight gate) and makes no
  decisions; every check runs in the broker (`broker/console.rs`).
- **Channel key `K_ui`.** At spawn the broker writes a random 32-byte key to the child's stdin; the child prints its port. A
  `Ui` connection's `Welcome` proves `K_ui` instead of the vault proof (the child has no vault key), and every `UiCall`
  carries `ui_mac(K_ui, "kg/v1/ui-req", nb, nc, path, session, body)`. A `Ui` connection may send only `UiCall`, and only a
  `Ui` connection may send it. The child exits when the broker closes its stdin; when the child exits, the broker drops its
  origin with every session, challenge and enrollment ticket.
- **Broker-side writes authorized by a passkey.** Console `rm`, `rename`, policy, settings, `add` and `rotate` are
  broker-side vault writes (`Shared::write_vault`), each after its own verified assertion. This extends ADR 0015, which
  limited broker writes to capability-reducing or create-only changes; the passkey assertion is the human approval that
  ADR 0015 relied on the passphrase for. They mirror the terminal commands' checks (handle and host validation, strength
  floor, redactor cap, collision check) and are audited with `channel: console`.
- **Native windows use `/usr/bin/osascript`**, not an `NSSecureTextField` FFI. That means no new `unsafe` code. The
  script, and with it the value, goes over stdin, never argv; the environment is empty. Entry uses `with hidden answer` (a
  secure field). Viewing uses a copyable field and `giving up after 30`; its stdout goes to /dev/null. One window at a time.
  **Linux:** `pinentry` from the same fixed, ownership-checked paths as the approval dialog (ADR 0025): `GETPIN` with a
  hidden field for entry, `MESSAGE` for view, in the desktop session the broker was unsealed from (none: fail closed).
  Cross-compiled for aarch64-musl; not yet run on a real Linux desktop. **Windows:** pending the platform layer
  (ADR 0010).
- **Console lock** is `Security.console_lock_secs` (index tag `0x0806`, choices 0 / 30 / 60 / 300 / 900, default 60). It's
  written only when changed, so vaults that never set it keep their exact encoding. Changing it needs Touch ID.
- **Enrollment link:** `keygent passkey add` proves the passphrase (`proof_c` over the label, frame `PASSKEY_ENROLL`). The
  broker mints a one-time 16-byte ticket (5 min), and the page removes it from the address bar on load.
- **Passphrase sign-in (owner request):** the page never takes the passphrase. `keygent ui --login` proves it in the
  terminal (frame `UI_LOGIN`, label `console-login`), and the broker mints a one-time 2-minute link (`#login=`). A
  passphrase session confirms each action with the OS prompt raised by the broker's own `__uv` helper
  (`native::confirm`, zero grant id/key, so the helper can't approve anything else). Only an explicit `y` counts.
- **Hosts and projects:** the console lists custody host requests (`allow handle → host?`, ADR 0022 C1c); approving one
  adds the host for good. A per-secret hosts editor saves through the policy action. "Add project" trusts a
  `.keygent.toml`: the broker reads it, the page shows the full text and hash, and the approval binds that hash. At
  commit the broker re-reads the file and refuses if it changed.
- **Front end:** 25.7 KB gzipped in total (target raised from 25 to 32 KB for the v0.2 pages: tables, icons, hosts,
  projects), embedded pre-compressed (`scripts/build-ui.sh`: Tailwind v4.3.5 standalone CLI,
  `gzip -9n`). The sign-in animation (fingerprint → auth line → vault, green on success) is plain SVG and CSS. A Lottie
  player was considered and rejected: about 250 KB of third-party JavaScript running in the page the human trusts for
  approvals.
- **Size:** aarch64-darwin release 1,637,616 → 1,720,640 B (+83,024: assets, HTTP server, console logic, ring ECDSA verify now
  linked). x86_64-musl was 2,051,560 B, so it's expected to cross the 2 MB **target** (still far under the 3 MB hard cap,
  ADR 0023); measured at release.
- **Tests:** `tests/console.rs` runs the real broker and `__ui` over HTTP with a software ES256 passkey. It covers enrollment
  through a single-use ticket; sign-in; metadata-only state (no canary); an approved delete; replay of a used assertion;
  a non-enrolled authenticator; a foreign origin; an approval for one action redeemed as another; wrong Host or Origin;
  missing or forged sessions; unknown actions; lock; and enrollment without the passphrase. Unit tests cover the challenge
  binding, strict hex, HTTP parsing (including smuggling cases), AppleScript quoting and the one-window rule.
  Also covered: the passphrase link (single use, wrong passphrase gets none), OS-confirmed actions (refused, then
  approved), and trusting a project (with a manifest changed after review refused).
- **Verified by the owner (2026-12-12, macOS):** real Touch ID passkey registration and sign-in on `http://localhost`, and
  the osascript view window. Not yet: Firefox/Edge, a real Linux desktop.
