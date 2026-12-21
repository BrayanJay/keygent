//! Streaming redactor (SPEC §5.8): the control that keeps vault values out of what the agent reads (T1/T2).
//!
//! Input layout: `[len][seed][secret: len bytes][output template…]`. The secret (8..=63 bytes) is planted into the
//! template in a chosen encoding, and the result is fed to a stream in seed-chosen chunk sizes.
//!
//! Property: the redacted output never contains the planted encoding of the secret, however the output is chunked.
//! Encodings are computed here, independently of `redact/encode.rs`: raw, hex (lower and upper), UTF-16LE (SPEC §5.8:
//! of the value's characters when it is UTF-8, else each byte widened).
#![no_main]

use keygent::fuzz_api::{MIN_PATTERN, Redactor};
use libfuzzer_sys::fuzz_target;

const HANDLE: &str = "fz";
/// Every byte a redaction marker can contain (vault hit and detector hit).
const MARKERS: &str = "‹keygent:fz›‹keygent:unknown›";

fn hex(v: &[u8], alpha: &[u8; 16]) -> Vec<u8> {
    v.iter()
        .flat_map(|b| [alpha[usize::from(b >> 4)], alpha[usize::from(b & 15)]])
        .collect()
}

fn utf16le(v: &[u8]) -> Vec<u8> {
    match std::str::from_utf8(v) {
        Ok(s) => s.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        Err(_) => v.iter().flat_map(|&b| [b, 0]).collect(),
    }
}

/// A needle found in the output could also be made of marker bytes the redactor wrote. It can't be when it holds a
/// byte no marker has (so it isn't inside one) and neither the first marker byte (0xE2) nor the last (0xBA) (so it
/// doesn't cross a marker edge). Such needles skip the check instead of failing it.
fn checkable(needle: &[u8]) -> bool {
    let m = MARKERS.as_bytes();
    !needle.contains(&0xE2) && !needle.contains(&0xBA) && needle.iter().any(|b| !m.contains(b))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fuzz_target!(|data: &[u8]| {
    let Some(([len, seed], rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let len = MIN_PATTERN + usize::from(*len) % 56;
    let Some((secret, template)) = rest.split_at_checked(len) else {
        return;
    };

    let needle = match seed % 4 {
        0 => secret.to_vec(),
        1 => hex(secret, b"0123456789abcdef"),
        2 => hex(secret, b"0123456789ABCDEF"),
        _ => utf16le(secret),
    };
    if !checkable(&needle) {
        return;
    }

    // Plant the needle at a seed-chosen offset of the template.
    let at = if template.is_empty() {
        0
    } else {
        usize::from(*seed) % (template.len() + 1)
    };
    let mut input = template[..at].to_vec();
    input.extend_from_slice(&needle);
    input.extend_from_slice(&template[at..]);

    let r = Redactor::new([(HANDLE, secret)]).expect("one small secret must build");

    // One shot.
    let (out, _) = r.redact_all(&input);
    assert!(!contains(&out, &needle), "secret leaked (one shot)");

    // Streamed in chunks of 1..=16 bytes, sizes drawn from the template bytes.
    let mut s = r.stream();
    let mut out = Vec::new();
    let mut i = 0;
    let mut k = 0;
    while i < input.len() {
        let step = 1 + usize::from(template.get(k).copied().unwrap_or(*seed)) % 16;
        let end = (i + step).min(input.len());
        s.push(&input[i..end], &mut out);
        i = end;
        k += 1;
    }
    s.finish(&mut out);
    assert!(!contains(&out, &needle), "secret leaked (streamed)");
});
