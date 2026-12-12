#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use super::*;

/// The challenge binds the action, handle and every parameter: changing any of them changes what Touch ID approves.
#[test]
fn action_challenge_binds_every_field() {
    let n = [1u8; 16];
    let base = Action::Policy {
        handle: "a/b".into(),
        mode: Mode::Approve,
        custody: true,
        hosts: vec!["api.x.com".into()],
    };
    let c0 = action_challenge(&n, &base).unwrap();
    let variants = [
        Action::Policy {
            handle: "a/c".into(),
            mode: Mode::Approve,
            custody: true,
            hosts: vec!["api.x.com".into()],
        },
        Action::Policy {
            handle: "a/b".into(),
            mode: Mode::Allow,
            custody: true,
            hosts: vec!["api.x.com".into()],
        },
        Action::Policy {
            handle: "a/b".into(),
            mode: Mode::Approve,
            custody: false,
            hosts: vec!["api.x.com".into()],
        },
        Action::Policy {
            handle: "a/b".into(),
            mode: Mode::Approve,
            custody: true,
            hosts: vec!["evil.test".into()],
        },
        Action::Rm {
            handle: "a/b".into(),
        },
    ];
    for v in &variants {
        assert_ne!(action_challenge(&n, v).unwrap(), c0, "{v:?}");
    }
    // a fresh nonce makes the same action a new challenge (no replay of an old assertion)
    assert_ne!(action_challenge(&[2u8; 16], &base).unwrap(), c0);
    assert_eq!(action_challenge(&n, &base).unwrap(), c0);
}

#[test]
fn grant_ids_are_strict_hex() {
    assert_eq!(hex_array::<2>("0aff"), Some([0x0a, 0xff]));
    assert_eq!(hex_array::<2>("0aff0"), None);
    assert_eq!(hex_array::<2>("zzzz"), None);
    assert_eq!(hex_array::<2>("+1ff"), None);
}

#[test]
fn stored_keys_round_trip() {
    let mut raw = vec![3u8; 32];
    raw.extend_from_slice(&[4u8; 32]);
    let k = cose_key(&raw).unwrap();
    assert_eq!((k.x, k.y), ([3u8; 32], [4u8; 32]));
    assert!(cose_key(&raw[..63]).is_none());
}

#[test]
fn sessions_expire_and_only_match_their_hash() {
    let mut c = Console::default();
    let tok = [9u8; 32];
    c.sessions.push(Session {
        hash: crypto::sha256(&tok),
        expires: Deadline::after(Duration::from_secs(60)),
        passkey: true,
    });
    assert!(c.session_ok(Some(&tok)).is_some());
    assert!(c.session_ok(Some(&[8u8; 32])).is_none());
    assert!(c.session_ok(None).is_none());
    c.sessions[0].expires = Deadline::after(Duration::ZERO);
    std::thread::sleep(Duration::from_millis(5));
    assert!(c.session_ok(Some(&tok)).is_none());
}

/// A passphrase-signed-in session is never treated as a passkey session (its actions need the OS prompt).
#[test]
fn session_kind_is_kept() {
    let mut c = Console::default();
    let (pk, pp) = ([1u8; 32], [2u8; 32]);
    for (t, passkey) in [(pk, true), (pp, false)] {
        c.sessions.push(Session {
            hash: crypto::sha256(&t),
            expires: Deadline::after(Duration::from_secs(60)),
            passkey,
        });
    }
    assert!(c.is_passkey_session(&crypto::sha256(&pk)));
    assert!(!c.is_passkey_session(&crypto::sha256(&pp)));
    assert!(!c.is_passkey_session(&crypto::sha256(&[3u8; 32])));
}
