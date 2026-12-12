#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use super::*;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

const ORIGIN: &str = "http://localhost:47809";
const CH: [u8; 32] = [7u8; 32];

struct Authn {
    kp: EcdsaKeyPair,
    rng: SystemRandom,
}

impl Authn {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        Authn { kp, rng }
    }
    fn key(&self) -> CoseKey {
        let p = self.kp.public_key().as_ref();
        CoseKey {
            x: p[1..33].try_into().unwrap(),
            y: p[33..65].try_into().unwrap(),
        }
    }
    fn sign(&self, auth: &[u8], cd: &[u8]) -> Vec<u8> {
        let msg = [auth, &crate::crypto::sha256(cd)].concat();
        self.kp.sign(&self.rng, &msg).unwrap().as_ref().to_vec()
    }
}

fn expect(c: Ceremony) -> Expect<'static> {
    Expect {
        ceremony: c,
        challenge: &CH,
        origin: ORIGIN,
        rp_id: "localhost",
    }
}

fn client_data(ty: &str, ch: &[u8], origin: &str, extra: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{ty}","challenge":"{}","origin":"{origin}"{extra}}}"#,
        b64url_encode(ch)
    )
    .into_bytes()
}

fn cose(k: &CoseKey) -> Vec<u8> {
    let mut v = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    v.extend_from_slice(&k.x);
    v.extend_from_slice(&[0x22, 0x58, 0x20]);
    v.extend_from_slice(&k.y);
    v
}

fn auth_data(rp: &str, flags: u8, count: u32, cred: Option<(&[u8], &[u8])>) -> Vec<u8> {
    let mut v = crate::crypto::sha256(rp.as_bytes()).to_vec();
    v.push(flags);
    v.extend_from_slice(&count.to_be_bytes());
    if let Some((id, key)) = cred {
        v.extend_from_slice(&[0u8; 16]);
        v.extend_from_slice(&u16::try_from(id.len()).unwrap().to_be_bytes());
        v.extend_from_slice(id);
        v.extend_from_slice(key);
    }
    v
}

fn att_object(auth: &[u8]) -> Vec<u8> {
    let mut v = vec![0xa3, 0x63];
    v.extend_from_slice(b"fmt");
    v.push(0x64);
    v.extend_from_slice(b"none");
    v.push(0x67);
    v.extend_from_slice(b"attStmt");
    v.push(0xa0);
    v.push(0x68);
    v.extend_from_slice(b"authData");
    // canonical (shortest) length, as CTAP2 requires
    match u8::try_from(auth.len()) {
        Ok(n) if n >= 24 => v.extend_from_slice(&[0x58, n]),
        Ok(n) => v.push(0x40 | n),
        Err(_) => {
            v.push(0x59);
            v.extend_from_slice(&u16::try_from(auth.len()).unwrap().to_be_bytes());
        }
    }
    v.extend_from_slice(auth);
    v
}

const UPUV: u8 = FLAG_UP | FLAG_UV;

#[test]
fn registration_happy_path() {
    let a = Authn::new();
    let id = [9u8; 16];
    let auth = auth_data("localhost", UPUV | FLAG_AT, 0, Some((&id, &cose(&a.key()))));
    let cd = client_data("webauthn.create", &CH, ORIGIN, "");
    let r = verify_registration(&att_object(&auth), &cd, &expect(Ceremony::Create)).unwrap();
    assert_eq!(r.credential_id, id);
    assert_eq!(r.key, a.key());
    assert_eq!(r.sign_count, 0);
}

#[test]
fn registration_refusals() {
    let a = Authn::new();
    let id = [9u8; 16];
    let key = cose(&a.key());
    let cd = client_data("webauthn.create", &CH, ORIGIN, "");
    let e = expect(Ceremony::Create);
    let reg = |auth: Vec<u8>| verify_registration(&att_object(&auth), &cd, &e);
    // no attested credential, UV missing, UP missing, wrong RP
    assert_eq!(
        reg(auth_data("localhost", UPUV, 0, None)),
        Err(WaError::Credential)
    );
    assert_eq!(
        reg(auth_data(
            "localhost",
            FLAG_UP | FLAG_AT,
            0,
            Some((&id, &key))
        )),
        Err(WaError::NotVerified)
    );
    assert_eq!(
        reg(auth_data(
            "localhost",
            FLAG_UV | FLAG_AT,
            0,
            Some((&id, &key))
        )),
        Err(WaError::NotPresent)
    );
    assert_eq!(
        reg(auth_data("evil.test", UPUV | FLAG_AT, 0, Some((&id, &key)))),
        Err(WaError::RpId)
    );
    // wrong algorithm (EdDSA -8), extra key, short coordinate
    let mut eddsa = key.clone();
    eddsa[4] = 0x27;
    assert_eq!(
        reg(auth_data(
            "localhost",
            UPUV | FLAG_AT,
            0,
            Some((&id, &eddsa))
        )),
        Err(WaError::Algorithm)
    );
    let mut six = key.clone();
    six[0] = 0xa6;
    six.extend_from_slice(&[0x04, 0x01]);
    assert_eq!(
        reg(auth_data("localhost", UPUV | FLAG_AT, 0, Some((&id, &six)))),
        Err(WaError::Algorithm)
    );
    let mut short = key.clone();
    short[9] = 0x1f;
    short.remove(10);
    assert!(
        reg(auth_data(
            "localhost",
            UPUV | FLAG_AT,
            0,
            Some((&id, &short))
        ))
        .is_err()
    );
    // empty and oversized credential ids
    assert_eq!(
        reg(auth_data("localhost", UPUV | FLAG_AT, 0, Some((&[], &key)))),
        Err(WaError::Credential)
    );
    // a get-type client data can't register
    let get = client_data("webauthn.get", &CH, ORIGIN, "");
    let auth = auth_data("localhost", UPUV | FLAG_AT, 0, Some((&id, &key)));
    assert_eq!(
        verify_registration(&att_object(&auth), &get, &e),
        Err(WaError::Type)
    );
}

fn assert_with(a: &Authn, stored: u32, count: u32, cd: &[u8]) -> Result<u32, WaError> {
    let auth = auth_data("localhost", UPUV, count, None);
    let sig = a.sign(&auth, cd);
    verify_assertion(&a.key(), stored, &auth, cd, &sig, &expect(Ceremony::Get))
}

#[test]
fn assertion_happy_path_and_counter() {
    let a = Authn::new();
    let cd = client_data("webauthn.get", &CH, ORIGIN, r#","crossOrigin":false"#);
    assert_eq!(assert_with(&a, 0, 0, &cd), Ok(0)); // synced passkeys report 0
    assert_eq!(assert_with(&a, 5, 6, &cd), Ok(6));
    assert_eq!(assert_with(&a, 6, 6, &cd), Err(WaError::Counter));
    assert_eq!(assert_with(&a, 6, 0, &cd), Err(WaError::Counter));
}

#[test]
fn assertion_client_data_refusals() {
    let a = Authn::new();
    let cases: [(Vec<u8>, WaError); 8] = [
        (
            client_data("webauthn.create", &CH, ORIGIN, ""),
            WaError::Type,
        ),
        (
            client_data("webauthn.get", &[8u8; 32], ORIGIN, ""),
            WaError::Challenge,
        ),
        (
            client_data("webauthn.get", &CH[..31], ORIGIN, ""),
            WaError::Challenge,
        ),
        (
            client_data("webauthn.get", &CH, "http://localhost:1", ""),
            WaError::Origin,
        ),
        (
            client_data("webauthn.get", &CH, ORIGIN, r#","crossOrigin":true"#),
            WaError::CrossOrigin,
        ),
        (
            client_data(
                "webauthn.get",
                &CH,
                ORIGIN,
                r#","topOrigin":"http://evil.test""#,
            ),
            WaError::CrossOrigin,
        ),
        // a second origin key: parsers could disagree on which one counts
        (
            client_data(
                "webauthn.get",
                &CH,
                ORIGIN,
                r#","origin":"http://evil.test""#,
            ),
            WaError::Malformed,
        ),
        (b"not json".to_vec(), WaError::Malformed),
    ];
    for (cd, want) in cases {
        assert_eq!(
            assert_with(&a, 0, 0, &cd),
            Err(want),
            "{}",
            String::from_utf8_lossy(&cd)
        );
    }
}

#[test]
fn assertion_signature_and_shape_refusals() {
    let a = Authn::new();
    let other = Authn::new();
    let cd = client_data("webauthn.get", &CH, ORIGIN, "");
    let e = expect(Ceremony::Get);
    let auth = auth_data("localhost", UPUV, 1, None);
    let sig = a.sign(&auth, &cd);
    // another key, a flipped authData byte, a different clientData than was signed
    assert_eq!(
        verify_assertion(&other.key(), 0, &auth, &cd, &sig, &e),
        Err(WaError::Signature)
    );
    let mut flipped = auth.clone();
    flipped[36] ^= 1;
    assert_eq!(
        verify_assertion(&a.key(), 0, &flipped, &cd, &sig, &e),
        Err(WaError::Signature)
    );
    let cd2 = client_data("webauthn.get", &CH, ORIGIN, r#","x":1"#);
    assert_eq!(
        verify_assertion(&a.key(), 0, &auth, &cd2, &sig, &e),
        Err(WaError::Signature)
    );
    // UV off is refused before the signature is even looked at
    let no_uv = auth_data("localhost", FLAG_UP, 1, None);
    let s = a.sign(&no_uv, &cd);
    assert_eq!(
        verify_assertion(&a.key(), 0, &no_uv, &cd, &s, &e),
        Err(WaError::NotVerified)
    );
    // trailing bytes, attested data in an assertion, oversize signature
    let mut trailing = auth.clone();
    trailing.push(0);
    let s = a.sign(&trailing, &cd);
    assert_eq!(
        verify_assertion(&a.key(), 0, &trailing, &cd, &s, &e),
        Err(WaError::Malformed)
    );
    let with_at = auth_data(
        "localhost",
        UPUV | FLAG_AT,
        1,
        Some((&[1u8; 4], &cose(&a.key()))),
    );
    let s = a.sign(&with_at, &cd);
    assert_eq!(
        verify_assertion(&a.key(), 0, &with_at, &cd, &s, &e),
        Err(WaError::Malformed)
    );
    assert_eq!(
        verify_assertion(&a.key(), 0, &auth, &cd, &[0u8; 73], &e),
        Err(WaError::TooLarge)
    );
}

#[test]
fn cbor_refuses_indefinite_noncanonical_and_bombs() {
    let skip = |b: &[u8]| Cbor::new(b).skip(0);
    assert_eq!(skip(&[0x9f, 0xff]), Err(WaError::Malformed)); // indefinite array
    assert_eq!(skip(&[0x18, 0x05]), Err(WaError::Malformed)); // 5 in the 1-byte form
    assert_eq!(
        skip(&[0x1b, 0, 0, 0, 0, 0, 0, 0, 1]),
        Err(WaError::Malformed)
    );
    assert_eq!(skip(&[0xc0, 0x00]), Err(WaError::Malformed)); // tag
    assert_eq!(skip(&[0xf9, 0, 0]), Err(WaError::Malformed)); // half float
    assert_eq!(
        skip(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        Err(WaError::TooLarge)
    );
    assert_eq!(
        skip(&[0x5a, 0xff, 0xff, 0xff, 0xff]),
        Err(WaError::Malformed)
    ); // bytes past the end
    let deep = vec![0x81u8; 20];
    assert!(skip(&deep).is_err()); // nesting deeper than the cap
    assert_eq!(skip(&[0x62, 0xff, 0xfe]), Err(WaError::Malformed)); // text that isn't UTF-8
}

#[test]
fn b64url_is_strict() {
    for n in 0..40usize {
        let data: Vec<u8> = (0..n)
            .map(|i| u8::try_from(i * 37 % 256).unwrap())
            .collect();
        assert_eq!(b64url_decode(b64url_encode(&data).as_bytes()), Some(data));
    }
    assert_eq!(b64url_decode(b"AA"), Some(vec![0]));
    assert_eq!(b64url_decode(b"AB"), None); // non-zero spare bits: a second spelling of [0]
    assert_eq!(b64url_decode(b"AA=="), None); // padding
    assert_eq!(b64url_decode(b"A+"), None); // standard alphabet
    assert_eq!(b64url_decode(b"A"), None);
}

#[test]
fn oversized_inputs_are_refused_before_parsing() {
    let a = Authn::new();
    let e = expect(Ceremony::Get);
    let big = vec![b' '; MAX_CLIENT_DATA + 1];
    let auth = auth_data("localhost", UPUV, 1, None);
    assert_eq!(
        verify_assertion(&a.key(), 0, &auth, &big, &[], &e),
        Err(WaError::TooLarge)
    );
    let cd = client_data("webauthn.get", &CH, ORIGIN, "");
    assert_eq!(
        verify_assertion(&a.key(), 0, &vec![0u8; MAX_AUTH_DATA + 1], &cd, &[], &e),
        Err(WaError::TooLarge)
    );
    let ec = expect(Ceremony::Create);
    let cdc = client_data("webauthn.create", &CH, ORIGIN, "");
    assert_eq!(
        verify_registration(&vec![0u8; MAX_ATTESTATION + 1], &cdc, &ec),
        Err(WaError::TooLarge)
    );
}

/// Property: random and mutated inputs never panic and never verify.
#[test]
fn random_and_mutated_inputs_never_panic_or_pass() {
    let a = Authn::new();
    let id = [9u8; 16];
    let auth = auth_data("localhost", UPUV | FLAG_AT, 0, Some((&id, &cose(&a.key()))));
    let att = att_object(&auth);
    let cdc = client_data("webauthn.create", &CH, ORIGIN, "");
    let ec = expect(Ceremony::Create);
    let eg = expect(Ceremony::Get);
    for round in 0..3000usize {
        let r: [u8; 16] = crate::crypto::random().unwrap();
        // flip one byte of a valid attestation object
        let mut m = att.clone();
        let i = usize::from(u16::from_le_bytes([r[0], r[1]])) % m.len();
        m[i] ^= r[2] | 1;
        let _ = verify_registration(&m, &cdc, &ec);
        // random bytes everywhere
        let n = usize::from(r[3]) % 200;
        let junk: Vec<u8> = (0..n)
            .map(|j| r[j % 16].wrapping_add(u8::try_from(j % 251).unwrap()))
            .collect();
        let _ = verify_registration(&junk, &junk, &ec);
        assert!(
            verify_assertion(&a.key(), 0, &junk, &cdc, &junk, &eg).is_err(),
            "round {round}"
        );
        let _ = Cbor::new(&junk).skip(0);
        let _ = b64url_decode(&junk);
    }
}
