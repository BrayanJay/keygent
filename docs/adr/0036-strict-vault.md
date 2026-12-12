# ADR 0036 — Strict vault: commands never hold a real value

- **Status:** accepted (owner decision 2026-12-12). S0 built in v0.2.0; S1–S7 planned.
- **Date:** 2026-12-12
- **Verified against:** `broker::grant::tests::strict_vault_refuses_plaintext_values`,
  `tests/cli.rs::strict_vault_refuses_plaintext_until_the_human_opts_in` (macOS, test-profile, temp root).

## Context

After the v0.1.0 leak report, the owner asked for leaks to be fixed "with a proper mechanism … think like a vault", and suggested
the shape: "fake vault-issued token, and in the exact place use the real token".

- Custody (ADR 0022) already does this for HTTP API keys: the command holds a format-preserving dummy and the broker's proxy
  swaps in the real value only on requests to hosts the human approved.
- Every other secret (database passwords, SSH keys, PEM files, service-account JSON) reached the approved command in plaintext.
  Once a value is inside code the agent can steer, no output filter can stop every transformation: short slices, encodings,
  arithmetic, a file written now and read later, or a same-user process reading the child's environment while it runs
  (THREATS gaps 1 and 8). Fragment redaction (v0.2.0) narrows this; it can't close it.

## Decision

**The rule: code the agent can run never holds a real value.** It holds keygent-issued fakes. The real value is used only inside
the broker, at the protocol step that needs it.

- **S0 (v0.2.0): strict switch.**
  - A non-custody handle carries `plaintext_runs` (FORMATS tag `0x0213`), **off** by default, including for every existing handle.
  - While it's off, any binding of that handle (env placeholder, `{{keygent-file:…}}`, manifest `$NAME`, allow-rule program) is
    refused with exit 77: `keygent: <h> is plaintext (strict vault) — ask the user: keygent edit <h> --plaintext-runs allow`.
  - The check runs in `grant::build` (before any prompt) and again at broker run start with the **live** flag, the one choke point
    for every grant kind. Turning the flag off also stops grants that were already approved.
  - Opting in is `keygent edit <h> --plaintext-runs allow`: passphrase, a warning that names the risk, an audited vault write.
    Approval per command still applies after opting in.
  - Unchanged: custody handles (dummies only), broker-side `query` and `http_request` (ADR 0029, 0031), and the human's own
    `reveal` (passphrase).
- **S1–S7: more protocols get fakes**, so fewer handles need the opt-in. Each is one PR with its own leak tests:

  | Step | Real value used by the broker | Command holds |
  |---|---|---|
  | S1 | `HTTPS_PROXY` + per-run CA, header swap (ADR 0022 C2) | dummy token |
  | S2 | SigV4 re-sign (C3) | dummy AWS key pair |
  | S3 | OAuth token request; returned access token kept (C4) | dummy secret and dummy access token |
  | S4 | Postgres SCRAM / Redis `AUTH` upstream, then relay | dummy password to a local port |
  | S5 | `ssh-agent` protocol, signing in the broker; approval per (key, server host key) | agent socket only |
  | S6 | GCP RS256 token exchange (`ring`) | dummy service-account file, dummy access token |
  | S7 | kubeconfig bearer swap; client-certificate TLS upstream | dummy kubeconfig |

  Signing uses `ring`, already linked (ADR 0034). No new crypto crates.

## Security (named tiers)

- **T1/T2 value theft through a command: closed** for every handle that isn't opted in. The child holds a dummy or nothing,
  so output, files, `/proc/<pid>/environ` and `KERN_PROCARGS2` hold no value.
- **Residual: opted-in handles** behave as before v0.2.0 (per-command approval, redaction including fragments). The human
  chose this per handle, with a warning, and it is audited.
- **Residual: use within the granted authority** (ADR 0022): the agent can use a custody credential on approved hosts.

## Consequences

- Breaking for existing plaintext handles: runs that used them stop with a clear next step until the human opts in, or until
  the handle moves to custody or a broker-side route. Pre-alpha, accepted by the owner.
- Tests that cover the plaintext path opt in explicitly (`tests/common::plaintext_runs`).
