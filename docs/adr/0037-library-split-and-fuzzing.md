# ADR 0037 — Library split and cargo-fuzz targets

- **Status:** proposed
- **Date:** 2026-12-21
- **Verified against:** cargo-fuzz 0.13.2, libfuzzer-sys 0.4.13, rustc 1.103.0-nightly (2026-12-20), Linux x86_64.
  Each target ran 5 minutes from an empty corpus (results in the PR that adds this ADR).

## Context

SPEC §11 lists fuzz targets (redactor, TLV, hook JSON, TOML, HTTP, CBOR, clientDataJSON, renderer); ADR 0004 promises a
TLV parser "small enough to fuzz completely"; ROADMAP Phase 1 still had "cargo-fuzz targets pending (tooling)".

cargo-fuzz builds each target as a separate binary that links the code under test as a **library**. keygent was a
binary-only crate (`src/main.rs` declared every module), so no fuzz target could reach the parsers.

## Options

1. **`src/lib.rs` + a hidden, feature-gated `fuzz_api`** — `lib.rs` declares the modules (all private) and the global
   allocator; `main.rs` keeps the panic hook and calls `keygent::run()`. The `fuzz` feature adds `fuzz_api`, a short list of
   re-exported parser entry points. Pros: every module is reachable with its real dependencies; nothing becomes public in
   a release build. Cons: one structural change to the crate root.
2. **`#[path = "../../src/…"]` includes in the fuzz crate** — no change to the crate. Cons: only works for files that use
   nothing else from the crate (`crate::` paths break); fragile as files gain imports. Rules out the redactor and messages.
3. **Std-only randomized tests under `cargo test`** — no new tooling. Cons: not coverage-guided, so deep parser states
   are rarely reached; doesn't meet SPEC §11.

## Decision

Option 1. `fuzz_api` exposes bytes-in, data-out functions only: hook JSON `parse`, frame `read`/`encode`, the
`proto::msg` decoders and encoders, and `Redactor` (built from `(&str, &[u8])` pairs). No secret type (`Secret`, `Dek`,
`Kek`, `Subkey`) is reachable from it, so the plaintext boundary (SPEC §4.2) is unchanged. The global allocator moves
to `lib.rs`, so unit tests and fuzzers run with the same zero-on-free allocator as the shipped binary.

`fuzz/` is its own Cargo workspace with its own `Cargo.lock`, seeded from the root lock so the fuzzers link the same
dependency versions as the release (e.g. `rustls` 0.23.46). `libfuzzer-sys` is a dependency of `fuzz/` only: the release
binary, `cargo test`, `preflight.sh` and `cargo deny` at the root never build it. Fuzzing needs nightly (sanitizers);
normal builds stay on the pinned stable toolchain.

First targets, each asserting a property beyond "no panic":
- `hook_json` — accepted input re-serializes (compact and pretty) to input the parser accepts; compact is a fixed point.
- `proto` — the frame reader and 19 message decoders: an accepted frame re-encodes to the bytes it consumed; a decoded
  message encodes, decodes again, and re-encodes to the same bytes (canonical).
- `redactor` — a secret planted raw, as hex (both cases) or as UTF-16LE, fed in one shot or in random 1–16 byte chunks,
  never appears in the output (T1/T2, SPEC §5.8). Needles that marker bytes could spell are skipped, not failed.

## Consequences

- Release binary: 2,404,128 → 2,401,440 B (linux-x86_64-gnu, release profile), within noise. No `fuzz_api` without the feature.
- Unit tests now run in the library target; `cargo test` output shows them under `src/lib.rs`.
- `cargo clippy --all-features` checks `fuzz_api`, so it can't rot.
- Next targets (separate PRs): POSIX tokenizer, console HTTP request parser, passkey CBOR and clientDataJSON, manifest
  TOML, `render_for_approval()`, Postgres/Redis reply parsers.
- Re-check when cargo-fuzz or libfuzzer-sys has a new major version.
