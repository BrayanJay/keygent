//! `shutdown` / `start` / `safeguard` (ADR 0035), end to end under `KEYGENT_TEST_ROOT` with a temp `HOME`.
#![cfg(all(unix, feature = "test-profile"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code"
)]

mod common;
use common::*;

fn settings(root: &Root) -> String {
    std::fs::read_to_string(root.0.join(".claude/settings.json")).unwrap_or_default()
}
fn running(root: &Root) -> bool {
    run(root, &["status"], &[]).1.contains("unsealed")
        || run(root, &["status"], &[]).2.contains("unsealed")
}

#[test]
fn shutdown_keeps_the_vault_and_removes_hooks_then_start_restores_both() {
    let root = Root::new();
    init(&root);
    let c = canary();
    assert_eq!(add(&root, "svc/key", &c).0, 0);
    assert_eq!(run(&root, &["integrate", "claude"], &[]).0, 0);
    assert!(settings(&root).contains("\"hook\""), "hooks installed");
    assert_eq!(unseal(&root, &[]).0, 0);
    assert!(wait_until(|| root.0.join("run/broker.lock").exists()));

    // a wrong passphrase changes nothing
    let (code, _, _) = run(&root, &["shutdown"], &["not it", "not it", "not it"]);
    assert_ne!(code, 0);
    assert!(settings(&root).contains("\"hook\""));

    let (code, _, err) = run(&root, &["shutdown"], &[PASS]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("keygent: shut down"), "{err}");
    assert!(
        !settings(&root).contains("\"hook\""),
        "keygent's hooks are gone: {}",
        settings(&root)
    );
    assert!(!running(&root), "broker sealed");
    // the vault is intact
    verify_list(&root);

    let (code, _, err) = run(&root, &["start"], &[PASS]);
    assert_eq!(code, 0, "{err}");
    assert!(settings(&root).contains("\"hook\""), "hooks back");
    assert_no_plaintext(&root, &c);
}

#[test]
fn safeguard_needs_the_os_prompt_and_the_phrase_then_erases_the_vault() {
    let root = Root::new();
    init(&root);
    let c = canary();
    assert_eq!(add(&root, "svc/key", &c).0, 0);
    assert_eq!(run(&root, &["integrate", "claude"], &[]).0, 0);

    // refused at the OS prompt: nothing erased
    std::fs::write(root.0.join("test-uv"), "n").unwrap();
    let (code, _, _) = run(&root, &["safeguard"], &["ERASE MY VAULT"]);
    assert_ne!(code, 0);
    assert!(root.data().join("vault.kgt").exists());

    // approved, but the phrase is wrong: nothing erased
    std::fs::write(root.0.join("test-uv"), "y").unwrap();
    let (code, _, _) = run(&root, &["safeguard"], &["erase it"]);
    assert_ne!(code, 0);
    assert!(root.data().join("vault.kgt").exists());

    // approved + phrase: the vault, its previous copy and the device key are gone, hooks removed, audit kept
    let (code, _, err) = run(&root, &["safeguard"], &["ERASE MY VAULT"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("keygent: vault erased"), "{err}");
    assert!(!root.data().join("vault.kgt").exists());
    assert!(!root.data().join("vault.kgt.prev").exists());
    assert!(
        !root.0.join("state/device.key").exists() && !root.data().join("state/device.key").exists()
    );
    assert!(!settings(&root).contains("\"hook\""));
    assert_ne!(
        run(&root, &["unseal"], &[PASS]).0,
        0,
        "nothing left to unseal"
    );
    assert_no_plaintext(&root, &c);
}

/// Without an OS prompt (none scripted), the passphrase is the fallback.
#[test]
fn safeguard_falls_back_to_the_passphrase() {
    let root = Root::new();
    init(&root);
    assert_eq!(add(&root, "svc/key", &canary()).0, 0);
    let (code, _, _) = run(&root, &["safeguard"], &["wrong", "wrong", "wrong"]);
    assert_ne!(code, 0);
    assert!(root.data().join("vault.kgt").exists());
    let (code, _, err) = run(&root, &["safeguard"], &[PASS, "ERASE MY VAULT"]);
    assert_eq!(code, 0, "{err}");
    assert!(!root.data().join("vault.kgt").exists());
}
