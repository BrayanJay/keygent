//! Web console end to end (SPEC §5.11, ADR 0005, ADR 0034): the real broker, its `keygent __ui` child and HTTP, with a
//! software passkey (ring ES256) standing in for Touch ID. Isolated under `KEYGENT_TEST_ROOT`.
#![cfg(all(unix, feature = "test-profile"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "test code"
)]

mod common;
use common::*;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use std::io::{Read, Write};
use std::net::TcpStream;

fn b64u(d: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut o = String::new();
    for c in d.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            o.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    o
}
fn sha256(d: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, d)
        .as_ref()
        .to_vec()
}
/// `"key":"value"` from a flat JSON reply.
fn jget(body: &str, key: &str) -> String {
    let pat = format!("\"{key}\":\"");
    let i = body.find(&pat).unwrap_or_else(|| panic!("{key} in {body}")) + pat.len();
    body[i..].split('"').next().unwrap().to_owned()
}

struct Http {
    port: u16,
}

impl Http {
    /// One request; returns (status, body). `host`/`origin` overridable for the negative cases.
    fn raw(
        &self,
        method: &str,
        path: &str,
        body: &str,
        session: Option<&str>,
        host: &str,
        origin: &str,
    ) -> (u32, String) {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(t) = session {
            req.push_str(&format!("X-Keygent-Session: {t}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);
        s.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        let status = out.split(' ').nth(1).unwrap().parse().unwrap();
        let body = out.split("\r\n\r\n").nth(1).unwrap_or_default().to_owned();
        (status, body)
    }
    fn post(&self, path: &str, body: &str, session: Option<&str>) -> (u32, String) {
        let host = format!("localhost:{}", self.port);
        let origin = format!("http://localhost:{}", self.port);
        self.raw("POST", path, body, session, &host, &origin)
    }
    fn origin(&self) -> String {
        format!("http://localhost:{}", self.port)
    }
}

struct Authn {
    kp: EcdsaKeyPair,
    rng: SystemRandom,
    id: [u8; 16],
}

impl Authn {
    fn new(id: u8) -> Self {
        let rng = SystemRandom::new();
        let p8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, p8.as_ref(), &rng).unwrap();
        Authn {
            kp,
            rng,
            id: [id; 16],
        }
    }
    fn attestation(&self, challenge: &str, origin: &str) -> (String, String) {
        let p = self.kp.public_key().as_ref();
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        cose.extend_from_slice(&p[1..33]);
        cose.extend_from_slice(&[0x22, 0x58, 0x20]);
        cose.extend_from_slice(&p[33..65]);
        let mut ad = sha256(b"localhost");
        ad.push(0x45); // UP | UV | AT
        ad.extend_from_slice(&0u32.to_be_bytes());
        ad.extend_from_slice(&[0u8; 16]);
        ad.extend_from_slice(&16u16.to_be_bytes());
        ad.extend_from_slice(&self.id);
        ad.extend_from_slice(&cose);
        let mut att = vec![0xa3, 0x63];
        att.extend_from_slice(b"fmt");
        att.push(0x64);
        att.extend_from_slice(b"none");
        att.push(0x67);
        att.extend_from_slice(b"attStmt");
        att.push(0xa0);
        att.push(0x68);
        att.extend_from_slice(b"authData");
        att.extend_from_slice(&[0x58, ad.len() as u8]);
        att.extend_from_slice(&ad);
        let cd = format!(
            r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#
        );
        (b64u(&att), b64u(cd.as_bytes()))
    }
    /// A `navigator.credentials.get` response for `challenge`, as JSON for `proof`.
    fn assert(&self, challenge: &str, origin: &str) -> String {
        let mut ad = sha256(b"localhost");
        ad.push(0x05); // UP | UV
        ad.extend_from_slice(&0u32.to_be_bytes());
        let cd =
            format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{origin}"}}"#);
        let msg = [ad.as_slice(), &sha256(cd.as_bytes())].concat();
        let sig = self.kp.sign(&self.rng, &msg).unwrap();
        format!(
            r#"{{"id":"{}","clientData":"{}","authData":"{}","signature":"{}"}}"#,
            b64u(&self.id),
            b64u(cd.as_bytes()),
            b64u(&ad),
            b64u(sig.as_ref())
        )
    }
}

/// `keygent passkey add` → enrollment link → software passkey registered by the broker.
fn enroll(root: &Root, a: &Authn) -> Http {
    let (code, _, err) = run(
        root,
        &["passkey", "add", "--label", "test key", "--no-open"],
        &[PASS],
    );
    assert_eq!(code, 0, "{err}");
    let url = err
        .lines()
        .find_map(|l| l.strip_prefix("keygent: console at "))
        .expect("console url")
        .to_owned();
    let port: u16 = url
        .trim_start_matches("http://localhost:")
        .split('/')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let ticket = url.split("#enroll=").nth(1).unwrap().to_owned();
    let http = Http { port };
    let (st, b) = http.post(
        "/api/enroll/begin",
        &format!(r#"{{"ticket":"{ticket}"}}"#),
        None,
    );
    assert_eq!(st, 200, "{b}");
    let (att, cd) = a.attestation(&jget(&b, "challenge"), &http.origin());
    let (st, b2) = http.post(
        "/api/enroll/finish",
        &format!(
            r#"{{"id":"{}","proof":{{"attestation":"{att}","clientData":"{cd}"}}}}"#,
            jget(&b, "id")
        ),
        None,
    );
    assert_eq!(st, 200, "{b2}");
    // the ticket was single-use
    let (st, _) = http.post(
        "/api/enroll/begin",
        &format!(r#"{{"ticket":"{ticket}"}}"#),
        None,
    );
    assert_eq!(st, 403);
    http
}

fn login(http: &Http, a: &Authn) -> String {
    let (st, b) = http.post("/api/login/begin", "{}", None);
    assert_eq!(st, 200, "{b}");
    let proof = a.assert(&jget(&b, "challenge"), &http.origin());
    let (st, b2) = http.post(
        "/api/login/finish",
        &format!(r#"{{"id":"{}","proof":{proof}}}"#, jget(&b, "id")),
        None,
    );
    assert_eq!(st, 200, "{b2}");
    jget(&b2, "token")
}

#[test]
fn console_enroll_login_state_and_approved_delete() {
    let (root, canary, _) = run_setup();
    let a = Authn::new(7);
    let http = enroll(&root, &a);
    let token = login(&http, &a);

    // metadata only: the handle is there, its value never is
    let host = format!("localhost:{}", http.port);
    let (st, state) = http.raw("GET", "/api/state", "", Some(&token), &host, &http.origin());
    assert_eq!(st, 200, "{state}");
    assert!(state.contains("svc/key"));
    assert!(!state.contains(&canary));

    // a delete needs its own assertion over a challenge bound to ("rm", "svc/key")
    let (st, b) = http.post(
        "/api/action/begin",
        r#"{"action":"rm","handle":"svc/key"}"#,
        Some(&token),
    );
    assert_eq!(st, 200, "{b}");
    let proof = a.assert(&jget(&b, "challenge"), &http.origin());
    let finish = format!(r#"{{"id":"{}","proof":{proof}}}"#, jget(&b, "id"));
    let (st, b2) = http.post("/api/action/finish", &finish, Some(&token));
    assert_eq!(st, 200, "{b2}");
    // replaying the same signed response does nothing: the challenge was single-use
    let (st, _) = http.post("/api/action/finish", &finish, Some(&token));
    assert_eq!(st, 403);
    let (_, state) = http.raw("GET", "/api/state", "", Some(&token), &host, &http.origin());
    // gone from the secrets list (the audit entries below it still name it, as they should)
    assert!(state.starts_with(r#"{"handles":[]"#), "{state}");
    // audited with the console channel
    let audit = std::fs::read_to_string(root.0.join("data/state/audit.jsonl"))
        .or_else(|_| std::fs::read_to_string(root.0.join("state/audit.jsonl")))
        .unwrap_or_default();
    assert!(
        audit.contains("\"event\":\"rm\"") && audit.contains("\"channel\":\"console\""),
        "{audit}"
    );
    assert_no_plaintext(&root, &canary);
}

#[test]
fn console_refuses_forgeries() {
    let (root, _canary, _) = run_setup();
    let a = Authn::new(7);
    let http = enroll(&root, &a);
    let token = login(&http, &a);
    let host = format!("localhost:{}", http.port);

    // DNS rebinding / cross-origin: wrong Host, wrong Origin, cross-site fetch
    assert_eq!(
        http.raw("GET", "/", "", None, "evil.test", &http.origin())
            .0,
        421
    );
    assert_eq!(
        http.raw(
            "POST",
            "/api/login/begin",
            "{}",
            None,
            &host,
            "http://evil.test"
        )
        .0,
        403
    );
    // no session, a made-up session
    assert_eq!(
        http.raw("GET", "/api/state", "", None, &host, &http.origin())
            .0,
        401
    );
    assert_eq!(
        http.raw(
            "GET",
            "/api/state",
            "",
            Some(&b64u(&[1u8; 32])),
            &host,
            &http.origin()
        )
        .0,
        401
    );

    // another authenticator (not enrolled) can't sign in
    let mallory = Authn::new(9);
    let (_, b) = http.post("/api/login/begin", "{}", None);
    let proof = mallory.assert(&jget(&b, "challenge"), &http.origin());
    assert_eq!(
        http.post(
            "/api/login/finish",
            &format!(r#"{{"id":"{}","proof":{proof}}}"#, jget(&b, "id")),
            None
        )
        .0,
        403
    );

    // an assertion for another origin (a page on another port) is refused
    let (_, b) = http.post("/api/login/begin", "{}", None);
    let proof = a.assert(&jget(&b, "challenge"), "http://localhost:1");
    assert_eq!(
        http.post(
            "/api/login/finish",
            &format!(r#"{{"id":"{}","proof":{proof}}}"#, jget(&b, "id")),
            None
        )
        .0,
        403
    );

    // an approval for one action can't be spent on another: sign the "view" challenge, redeem it as... the same id
    // only — and a signature over a different challenge fails
    let (_, rm) = http.post(
        "/api/action/begin",
        r#"{"action":"rm","handle":"svc/key"}"#,
        Some(&token),
    );
    let (_, view) = http.post(
        "/api/action/begin",
        r#"{"action":"view","handle":"svc/key"}"#,
        Some(&token),
    );
    let proof_for_view = a.assert(&jget(&view, "challenge"), &http.origin());
    let (st, _) = http.post(
        "/api/action/finish",
        &format!(r#"{{"id":"{}","proof":{proof_for_view}}}"#, jget(&rm, "id")),
        Some(&token),
    );
    assert_eq!(st, 403);
    let (_, state) = http.raw("GET", "/api/state", "", Some(&token), &host, &http.origin());
    assert!(
        state.contains("svc/key"),
        "the delete must not have happened"
    );

    // unknown or malformed actions never get a challenge
    assert_eq!(
        http.post(
            "/api/action/begin",
            r#"{"action":"shell","handle":"svc/key"}"#,
            Some(&token)
        )
        .0,
        400
    );
    assert_eq!(
        http.post(
            "/api/action/begin",
            r#"{"action":"rm","handle":"nope/none"}"#,
            Some(&token)
        )
        .0,
        400
    );

    // locking ends the session on the broker
    assert_eq!(http.post("/api/lock", "{}", Some(&token)).0, 200);
    assert_eq!(
        http.raw("GET", "/api/state", "", Some(&token), &host, &http.origin())
            .0,
        401
    );
}

/// `keygent ui --login`: the passphrase is typed in the terminal, the browser gets a one-time link; in that session
/// every action is confirmed by the broker-raised OS prompt (scripted here through `test-uv`).
#[test]
fn passphrase_login_link_and_os_confirmed_actions() {
    let (root, _canary, _) = run_setup();
    // a wrong passphrase gets no link
    let (code, _, err) = run(&root, &["ui", "--login", "--no-open"], &["no", "no", "no"]);
    assert_ne!(code, 0);
    assert!(!err.contains("#login="), "{err}");
    let (code, _, err) = run(&root, &["ui", "--login", "--no-open"], &[PASS]);
    assert_eq!(code, 0, "{err}");
    let url = err
        .lines()
        .find_map(|l| l.strip_prefix("keygent: console at "))
        .expect("url")
        .to_owned();
    let port: u16 = url
        .trim_start_matches("http://localhost:")
        .split('/')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let ticket = url.split("#login=").nth(1).unwrap().to_owned();
    let http = Http { port };
    let (st, b) = http.post(
        "/api/login/ticket",
        &format!(r#"{{"ticket":"{ticket}"}}"#),
        None,
    );
    assert_eq!(st, 200, "{b}");
    assert!(b.contains(r#""method":"passphrase""#), "{b}");
    let token = jget(&b, "token");
    // single use
    let (st, _) = http.post(
        "/api/login/ticket",
        &format!(r#"{{"ticket":"{ticket}"}}"#),
        None,
    );
    assert_eq!(st, 403);

    // actions need the OS prompt: refused → nothing happens
    std::fs::write(root.0.join("test-uv"), "n").unwrap();
    let (st, b) = http.post(
        "/api/action/begin",
        r#"{"action":"rm","handle":"svc/key"}"#,
        Some(&token),
    );
    assert_eq!(st, 200, "{b}");
    assert!(b.contains(r#""native":true"#), "{b}");
    let (st, _) = http.post(
        "/api/action/finish",
        &format!(r#"{{"id":"{}"}}"#, jget(&b, "id")),
        Some(&token),
    );
    assert_eq!(st, 403);
    let host = format!("localhost:{}", http.port);
    let (_, state) = http.raw("GET", "/api/state", "", Some(&token), &host, &http.origin());
    assert!(
        state.contains("svc/key"),
        "not deleted without the OS prompt"
    );
    // approved → done
    std::fs::write(root.0.join("test-uv"), "y").unwrap();
    let (_, b) = http.post(
        "/api/action/begin",
        r#"{"action":"rm","handle":"svc/key"}"#,
        Some(&token),
    );
    let (st, b2) = http.post(
        "/api/action/finish",
        &format!(r#"{{"id":"{}"}}"#, jget(&b, "id")),
        Some(&token),
    );
    assert_eq!(st, 200, "{b2}");
    let (_, state) = http.raw("GET", "/api/state", "", Some(&token), &host, &http.origin());
    assert!(state.starts_with(r#"{"handles":[]"#), "{state}");
    let seen = std::fs::read_to_string(root.0.join("test-uv-seen")).unwrap_or_default();
    assert!(seen.contains("keygent console: rm svc/key"), "{seen}");
}

/// Trust a project from the console: the broker shows the manifest, and the approval binds the hash of those bytes.
#[test]
fn trust_a_project_from_the_console() {
    let (root, _canary, proj) = run_setup();
    std::fs::write(
        proj.join(".keygent.toml"),
        "version = 1\n\n[secrets]\n\"svc/key\" = { env = \"SVC_KEY\" }\n",
    )
    .unwrap();
    let a = Authn::new(7);
    let http = enroll(&root, &a);
    let token = login(&http, &a);
    let body = format!(
        r#"{{"action":"trust","handle":"","params":{{"path":"{}"}}}}"#,
        proj.display()
    );
    let (st, b) = http.post("/api/action/begin", &body, Some(&token));
    assert_eq!(st, 200, "{b}");
    assert!(
        b.contains("SVC_KEY") && b.contains(r#""sha256":""#),
        "the page gets the manifest to show: {b}"
    );
    // the file changes after the human saw it: the approval no longer matches
    std::fs::write(
        proj.join(".keygent.toml"),
        "version = 1\n\n[secrets]\n\"svc/key\" = { env = \"OTHER_NAME\" }\n",
    )
    .unwrap();
    let proof = a.assert(&jget(&b, "challenge"), &http.origin());
    let (st, _) = http.post(
        "/api/action/finish",
        &format!(r#"{{"id":"{}","proof":{proof}}}"#, jget(&b, "id")),
        Some(&token),
    );
    assert_ne!(st, 200, "changed manifest must not be trusted");
    // unchanged → trusted
    let (_, b) = http.post("/api/action/begin", &body, Some(&token));
    let proof = a.assert(&jget(&b, "challenge"), &http.origin());
    let (st, b2) = http.post(
        "/api/action/finish",
        &format!(r#"{{"id":"{}","proof":{proof}}}"#, jget(&b, "id")),
        Some(&token),
    );
    assert_eq!(st, 200, "{b2}");
    let host = format!("localhost:{}", http.port);
    let (_, state) = http.raw("GET", "/api/state", "", Some(&token), &host, &http.origin());
    assert!(state.contains(".keygent.toml"), "{state}");
}

/// Without the passphrase, an agent can't get an enrollment link (it could otherwise enroll its own authenticator).
#[test]
fn passkey_enrollment_needs_the_passphrase() {
    let (root, _canary, _) = run_setup();
    let (code, _, err) = run(
        &root,
        &["passkey", "add", "--no-open"],
        &["not the passphrase", "nope", "still not"],
    );
    assert_ne!(code, 0);
    assert!(!err.contains("#enroll="), "{err}");
}
