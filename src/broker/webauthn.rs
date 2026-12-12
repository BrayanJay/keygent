//! Passkey (WebAuthn) checks for the web console (SPEC §5.11, ADR 0005, ADR 0034).
//!
//! The broker is the only place that decides whether a console login or action is approved. This module checks what a
//! browser returned for a passkey registration or assertion:
//! - `clientDataJSON`: `type`, `challenge` and `origin` each appear exactly once and match; `crossOrigin` true and any
//!   `topOrigin` are refused (no framing);
//! - authenticator data: the RP ID hash is `SHA-256("localhost")`, **UP and UV are both set**, the attested-credential
//!   flag matches the ceremony, and no bytes are left over;
//! - the credential public key is COSE EC2 / ES256 / P-256 with exactly those parameters;
//! - the ES256 signature over `authData ‖ SHA-256(clientDataJSON)`, checked with ring (ADR 0034);
//! - the sign counter: when either side is non-zero it must increase (synced passkeys report 0, ADR 0005).
//!
//! Every input is capped before parsing; all parsers are total (no panics, no indexing). Nothing here is secret: passkey
//! data is public, so the checks don't need to run in constant time, except the challenge comparison, which does.

use crate::crypto;

/// Caps (checked before any parsing work).
const MAX_CLIENT_DATA: usize = 2048;
const MAX_ATTESTATION: usize = 4096;
const MAX_AUTH_DATA: usize = 2048;
const MAX_SIG: usize = 72; // DER ECDSA P-256 is at most 72 bytes
const MAX_CRED_ID: usize = 1023; // WebAuthn L3 §5.8.3 credentialIdLength upper bound
const MAX_CBOR_DEPTH: usize = 8;
const MAX_CBOR_ITEMS: usize = 64;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

/// Why a passkey response was refused. Carries no input bytes.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum WaError {
    TooLarge,
    Malformed,
    Type,
    Challenge,
    Origin,
    CrossOrigin,
    RpId,
    NotPresent,
    NotVerified,
    Credential,
    Algorithm,
    Signature,
    Counter,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Ceremony {
    Create,
    Get,
}

/// What the broker expects: the one-time challenge it issued, the origin of the live `keygent-ui` child and the RP ID.
pub struct Expect<'a> {
    pub ceremony: Ceremony,
    pub challenge: &'a [u8; 32],
    pub origin: &'a str,
    pub rp_id: &'a str,
}

/// An ES256 public key (P-256 affine coordinates).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct CoseKey {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

impl CoseKey {
    /// SEC1 uncompressed point, the form ring verifies with.
    fn sec1(&self) -> Vec<u8> {
        [&[0x04u8][..], &self.x, &self.y].concat()
    }
}

/// A registration that passed every check.
#[derive(Debug, PartialEq, Eq)]
pub struct Registered {
    pub credential_id: Vec<u8>,
    pub key: CoseKey,
    pub sign_count: u32,
}

/// Check a registration (`navigator.credentials.create`) response. Attestation is not verified (ADR 0005: none).
pub fn verify_registration(
    attestation_object: &[u8],
    client_data: &[u8],
    e: &Expect,
) -> Result<Registered, WaError> {
    if attestation_object.len() > MAX_ATTESTATION {
        return Err(WaError::TooLarge);
    }
    check_client_data(client_data, e)?;
    let auth = attestation_auth_data(attestation_object)?;
    let a = parse_auth_data(auth, e.rp_id)?;
    let cred = a.cred.ok_or(WaError::Credential)?;
    Ok(Registered {
        credential_id: cred.id,
        key: cred.key,
        sign_count: a.sign_count,
    })
}

/// Check an assertion (`navigator.credentials.get`) for a stored key. Returns the new sign counter to store.
pub fn verify_assertion(
    key: &CoseKey,
    stored_count: u32,
    auth_data: &[u8],
    client_data: &[u8],
    signature: &[u8],
    e: &Expect,
) -> Result<u32, WaError> {
    if signature.len() > MAX_SIG {
        return Err(WaError::TooLarge);
    }
    check_client_data(client_data, e)?;
    let a = parse_auth_data(auth_data, e.rp_id)?;
    if a.cred.is_some() {
        return Err(WaError::Malformed); // assertions never carry attested credential data
    }
    let mut msg = Vec::with_capacity(auth_data.len().saturating_add(32));
    msg.extend_from_slice(auth_data);
    msg.extend_from_slice(&crypto::sha256(client_data));
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, key.sec1())
        .verify(&msg, signature)
        .map_err(|_| WaError::Signature)?;
    if (stored_count != 0 || a.sign_count != 0) && a.sign_count <= stored_count {
        return Err(WaError::Counter); // a cloned authenticator, or a replayed assertion
    }
    Ok(a.sign_count)
}

// ── clientDataJSON ──────────────────────────────────────────────────────────

fn check_client_data(raw: &[u8], e: &Expect) -> Result<(), WaError> {
    use crate::hook::json::{self, Value};
    if raw.len() > MAX_CLIENT_DATA {
        return Err(WaError::TooLarge);
    }
    let v = json::parse(raw).ok_or(WaError::Malformed)?;
    let Value::Obj(fields) = &v else {
        return Err(WaError::Malformed);
    };
    // exactly-once fields: a duplicate key could make two parsers disagree about the origin
    let once = |k: &str| -> Result<&str, WaError> {
        let mut it = fields.iter().filter(|(x, _)| x == k);
        match (it.next(), it.next()) {
            (Some((_, Value::Str(s))), None) => Ok(s.as_str()),
            _ => Err(WaError::Malformed),
        }
    };
    let want = match e.ceremony {
        Ceremony::Create => "webauthn.create",
        Ceremony::Get => "webauthn.get",
    };
    if once("type")? != want {
        return Err(WaError::Type);
    }
    let ch = b64url_decode(once("challenge")?.as_bytes()).ok_or(WaError::Challenge)?;
    if !crypto::ct_eq(&ch, e.challenge) {
        return Err(WaError::Challenge);
    }
    if once("origin")? != e.origin {
        return Err(WaError::Origin);
    }
    for (k, val) in fields {
        match (k.as_str(), val) {
            ("crossOrigin", Value::Bool(false)) => {}
            ("crossOrigin", _) | ("topOrigin", _) => return Err(WaError::CrossOrigin),
            _ => {}
        }
    }
    Ok(())
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Unpadded base64url (RFC 4648 §5).
pub fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().saturating_mul(4).div_ceil(3));
    for chunk in data.chunks(3) {
        let b =
            [chunk.first(), chunk.get(1), chunk.get(2)].map(|x| u32::from(x.copied().unwrap_or(0)));
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        let chars = chunk.len().saturating_add(1);
        for i in 0..chars {
            let shift = 18u32.saturating_sub(6u32.saturating_mul(u32::try_from(i).unwrap_or(0)));
            let idx = usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
            out.push(char::from(B64URL.get(idx).copied().unwrap_or(b'A')));
        }
    }
    out
}

/// Strict unpadded base64url, as browsers encode the challenge: decoding then re-encoding must give the input back,
/// so there is exactly one accepted spelling of each value.
pub fn b64url_decode(s: &[u8]) -> Option<Vec<u8>> {
    if s.len() > 256 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len());
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in s {
        let v = u32::try_from(B64URL.iter().position(|&x| x == c)?).ok()?;
        acc = ((acc << 6) | v) & 0xff_ffff;
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    (b64url_encode(&out).as_bytes() == s).then_some(out)
}

// ── authenticator data ──────────────────────────────────────────────────────

struct AttestedCred {
    id: Vec<u8>,
    key: CoseKey,
}

struct AuthData {
    sign_count: u32,
    cred: Option<AttestedCred>,
}

fn parse_auth_data(raw: &[u8], rp_id: &str) -> Result<AuthData, WaError> {
    if raw.len() > MAX_AUTH_DATA {
        return Err(WaError::TooLarge);
    }
    let mut r = Reader { b: raw };
    let rp_hash = r.take(32).ok_or(WaError::Malformed)?;
    if !crypto::ct_eq(rp_hash, &crypto::sha256(rp_id.as_bytes())) {
        return Err(WaError::RpId);
    }
    let flags = r.u8().ok_or(WaError::Malformed)?;
    if flags & FLAG_UP == 0 {
        return Err(WaError::NotPresent);
    }
    if flags & FLAG_UV == 0 {
        return Err(WaError::NotVerified);
    }
    let sign_count = u32::from_be_bytes(r.array().ok_or(WaError::Malformed)?);
    let cred = if flags & FLAG_AT != 0 {
        let _aaguid: [u8; 16] = r.array().ok_or(WaError::Malformed)?;
        let len = usize::from(u16::from_be_bytes(r.array().ok_or(WaError::Malformed)?));
        if len == 0 || len > MAX_CRED_ID {
            return Err(WaError::Credential);
        }
        let id = r.take(len).ok_or(WaError::Malformed)?.to_vec();
        let mut c = Cbor::new(r.b);
        let key = cose_key(&mut c)?;
        r.b = c.rest();
        Some(AttestedCred { id, key })
    } else {
        None
    };
    if flags & FLAG_ED != 0 {
        let mut c = Cbor::new(r.b);
        c.skip(0)?; // extensions map: not used, but must be well-formed
        r.b = c.rest();
    }
    if !r.b.is_empty() {
        return Err(WaError::Malformed);
    }
    Ok(AuthData { sign_count, cred })
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (h, t) = self.b.split_at_checked(n)?;
        self.b = t;
        Some(h)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
}

// ── CBOR subset (RFC 8949): what attestation objects and COSE keys use ─────

#[derive(Debug, PartialEq, Eq)]
enum Item<'a> {
    Uint(u64),
    Nint(u64), // value is -1 - n
    Bytes(&'a [u8]),
    Text(&'a [u8]),
    Array(u64),
    Map(u64),
    Simple(u8),
}

struct Cbor<'a> {
    b: &'a [u8],
    items: usize,
}

impl<'a> Cbor<'a> {
    fn new(b: &'a [u8]) -> Self {
        Cbor { b, items: 0 }
    }
    fn rest(&self) -> &'a [u8] {
        self.b
    }
    fn byte(&mut self) -> Result<u8, WaError> {
        let (&h, t) = self.b.split_first().ok_or(WaError::Malformed)?;
        self.b = t;
        Ok(h)
    }
    fn arg(&mut self, info: u8) -> Result<u64, WaError> {
        let n = match info {
            0..=23 => return Ok(u64::from(info)),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return Err(WaError::Malformed), // 28–30 reserved, 31 indefinite length: refused
        };
        let (h, t) = self.b.split_at_checked(n).ok_or(WaError::Malformed)?;
        self.b = t;
        let v = h.iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
        // canonical: the shortest form only, so one key has one encoding
        let min = match n {
            1 => 24,
            2 => 0x100,
            4 => 0x1_0000,
            _ => 0x1_0000_0000,
        };
        if v < min {
            return Err(WaError::Malformed);
        }
        Ok(v)
    }
    fn item(&mut self) -> Result<Item<'a>, WaError> {
        self.items = self.items.checked_add(1).ok_or(WaError::Malformed)?;
        if self.items > MAX_CBOR_ITEMS {
            return Err(WaError::TooLarge);
        }
        let h = self.byte()?;
        let (major, info) = (h >> 5, h & 0x1f);
        if major == 7 {
            return match info {
                20..=22 => Ok(Item::Simple(info)), // false, true, null
                _ => Err(WaError::Malformed), // floats and other simple values aren't used here
            };
        }
        let v = self.arg(info)?;
        Ok(match major {
            0 => Item::Uint(v),
            1 => Item::Nint(v),
            2 | 3 => {
                let n = usize::try_from(v).map_err(|_| WaError::Malformed)?;
                let (s, t) = self.b.split_at_checked(n).ok_or(WaError::Malformed)?;
                self.b = t;
                if major == 2 {
                    Item::Bytes(s)
                } else {
                    std::str::from_utf8(s).map_err(|_| WaError::Malformed)?;
                    Item::Text(s)
                }
            }
            4 => Item::Array(v),
            5 => Item::Map(v),
            _ => return Err(WaError::Malformed), // tags (6) aren't used here
        })
    }
    /// Skip one complete item, nested containers included.
    fn skip(&mut self, depth: usize) -> Result<(), WaError> {
        if depth > MAX_CBOR_DEPTH {
            return Err(WaError::Malformed);
        }
        let children = match self.item()? {
            Item::Array(n) => n,
            Item::Map(n) => n.saturating_mul(2),
            _ => 0,
        };
        // the item budget bounds the loop too: each child costs one item, so a huge count fails fast
        if children > MAX_CBOR_ITEMS as u64 {
            return Err(WaError::TooLarge);
        }
        for _ in 0..children {
            self.skip(depth.saturating_add(1))?;
        }
        Ok(())
    }
}

/// `authData` from an attestation object `{"fmt": tstr, "attStmt": map, "authData": bstr}`.
fn attestation_auth_data(raw: &[u8]) -> Result<&[u8], WaError> {
    let mut c = Cbor::new(raw);
    let Item::Map(n) = c.item()? else {
        return Err(WaError::Malformed);
    };
    if n > 3 {
        return Err(WaError::Malformed);
    }
    let mut auth: Option<&[u8]> = None;
    for _ in 0..n {
        let Item::Text(k) = c.item()? else {
            return Err(WaError::Malformed);
        };
        if k == b"authData" {
            if auth.is_some() {
                return Err(WaError::Malformed);
            }
            let Item::Bytes(b) = c.item()? else {
                return Err(WaError::Malformed);
            };
            auth = Some(b);
        } else {
            c.skip(1)?;
        }
    }
    if !c.rest().is_empty() {
        return Err(WaError::Malformed);
    }
    auth.ok_or(WaError::Malformed)
}

/// COSE_Key (RFC 9053): exactly kty 2 (EC2), alg -7 (ES256), crv 1 (P-256), x and y of 32 bytes each.
fn cose_key(c: &mut Cbor) -> Result<CoseKey, WaError> {
    let Item::Map(n) = c.item()? else {
        return Err(WaError::Malformed);
    };
    if n != 5 {
        return Err(WaError::Algorithm);
    }
    let (mut kty, mut alg, mut crv) = (false, false, false);
    let (mut x, mut y): (Option<[u8; 32]>, Option<[u8; 32]>) = (None, None);
    for _ in 0..n {
        let k = c.item()?;
        let v = c.item()?;
        match (k, v) {
            (Item::Uint(1), Item::Uint(2)) if !kty => kty = true,
            (Item::Uint(3), Item::Nint(6)) if !alg => alg = true, // -7
            (Item::Nint(0), Item::Uint(1)) if !crv => crv = true, // -1: crv = P-256
            (Item::Nint(1), Item::Bytes(b)) if x.is_none() => {
                x = Some(b.try_into().map_err(|_| WaError::Algorithm)?)
            }
            (Item::Nint(2), Item::Bytes(b)) if y.is_none() => {
                y = Some(b.try_into().map_err(|_| WaError::Algorithm)?)
            }
            _ => return Err(WaError::Algorithm),
        }
    }
    // a point not on the curve can't verify any signature, so such a key fails closed at every login (ring checks it)
    match (kty && alg && crv, x, y) {
        (true, Some(x), Some(y)) => Ok(CoseKey { x, y }),
        _ => Err(WaError::Algorithm),
    }
}

#[cfg(test)]
#[path = "webauthn_tests.rs"]
mod tests;
