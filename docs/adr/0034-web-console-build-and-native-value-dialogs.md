# ADR 0034 — Web console: front-end build, ES256 via ring, values only in native dialogs

- **Status:** accepted (owner decisions 2026-12-12). Amends [ADR 0005](0005-web-console.md) and SPEC §5.5.1 / §5.11.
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
