# Quick guide: cut a release, install, start

## 1. Cut a release (maintainer)

The release workflow runs only when started by hand. It refuses to run unless the tag's commit is on `main` and
`Cargo.toml`'s version matches the tag.

```sh
# a. Bump the version (Cargo.toml is still 0.0.0). Merge it to main through a normal PR.
git switch -c release/v0.1.0
sed -i '' 's/^version = "0.0.0"/version = "0.1.0"/' Cargo.toml   # Linux: sed -i 's/…/…/'
cargo check                                                      # updates Cargo.lock (CI builds with --locked)
git commit -am "🔖 v0.1.0"
git push -u origin release/v0.1.0                                # open the PR and merge it

# b. Tag the merged commit on main
git switch main && git pull
git tag -a v0.1.0 -m "keygent v0.1.0"
git push origin v0.1.0
```

c. (Optional dry run) **Actions → release → Run workflow**, choose branch `main` and mode `snapshot`. It builds every target
and publishes nothing.

d. **Actions → release → Run workflow**. Set **Use workflow from** to **Tags → `v0.1.0`** and mode to `release`.
The workflow runs checks, cargo-deny, the 6 builds, the size check, the cosign signature and the attestation. Then it
publishes the GitHub release and updates the Homebrew tap.

Things to know:

- **Use a plain `vX.Y.Z` tag.** `install.sh` accepts only `vX.Y.Z`, and a tag like `v0.1.0-rc1` is marked as a prerelease,
  which `releases/latest` skips. So the curl installer would not find it.
- The **homebrew** job needs the `HOMEBREW_TAP_TOKEN` secret. If the secret is missing, only that job fails. The GitHub release
  is already published by then, and the curl install works. Until the token is set, update the tap by hand:

  ```sh
  T=v0.1.0; D=$(mktemp -d)
  gh release download "$T" -R DiyRex/keygent -p SHA256SUMS -p SHA256SUMS.sigstore.json -D "$D"
  cosign verify-blob "$D/SHA256SUMS" --bundle "$D/SHA256SUMS.sigstore.json" \
    --certificate-identity "https://github.com/DiyRex/keygent/.github/workflows/release.yml@refs/tags/$T" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  git clone git@github.com:DiyRex/homebrew-tap.git "$D/tap" && mkdir -p "$D/tap/Formula"
  sh scripts/brew-formula.sh "$T" "$D/SHA256SUMS" > "$D/tap/Formula/keygent.rb"
  git -C "$D/tap" add Formula/keygent.rb && git -C "$D/tap" commit -m "🔖 keygent $T" && git -C "$D/tap" push
  ```
- The workflow file must stay named `release.yml`. `install.sh` pins the signing identity to that name.
- A failed run can be rerun from the same tag. The release uses `mode: keep-existing`, so assets that are already
  uploaded are kept.

## 2. Install

```sh
curl -fsSL https://raw.githubusercontent.com/DiyRex/keygent/main/install.sh | sh
```

The installer verifies the Sigstore signature and the SHA-256 checksum, then installs to `~/.local/bin/keygent`
(no sudo). If `~/.local/bin` isn't on your `PATH`, add it. If you get `command not found`, run `hash -r` or open a new terminal.

```sh
keygent version                  # should print 0.1.0
keygent doctor                   # read-only health check
```

To install a specific version: `curl -fsSL …/install.sh | sh -s -- --version v0.1.0`

## 3. Start

```sh
keygent init                     # create the vault + passphrase; write down the recovery key it shows
keygent add stripe/live          # paste the value in YOUR terminal, never in the chat
keygent integrate claude         # install the Claude Code hooks + skill
keygent unseal                   # unlock for this session (default 8h)
keygent status                   # sealed/unsealed, time left
```

### Web console (optional)

```sh
keygent passkey add              # once: your passphrase in the terminal, then Touch ID in the browser
keygent ui                       # opens the console; sign in with Touch ID
```

Approve requests, manage secrets and see activity. Every change asks for Touch ID. Values are added and shown in
native macOS windows (with your session words), never in the browser. The console locks when you leave the tab.

In Claude Code, refer to a secret by its handle, for example *"List my Stripe customers using {{keygent:stripe/live}}"*.
The first time, you approve the exact command (Touch ID or `keygent approve`).
Run `keygent seal` to lock the vault when you're done.

The full command reference is in the [README](../README.md#usage-guide).
