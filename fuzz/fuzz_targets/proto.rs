//! Broker protocol: frame header and TLV message decoders (ADR 0004, "small enough to fuzz completely"). Frames
//! arrive from any same-user process (T2), before and after mutual auth.
//!
//! Input: byte 0 picks a decoder, the rest is its payload. Properties: no decoder panics or hangs; every value a
//! decoder accepts, its encoder can encode; that encoding decodes again and re-encodes to the same bytes (canonical).
#![no_main]

use keygent::fuzz_api::msg;
use keygent::fuzz_api::{frame_encode, frame_read};
use libfuzzer_sys::fuzz_target;

/// `dec` accepted `b`: its value must survive `enc` → `dec` → `enc` byte for byte.
fn roundtrip<T, E: std::fmt::Debug>(
    b: &[u8],
    dec: impl Fn(&[u8]) -> Result<T, E>,
    enc: impl Fn(&T) -> Result<Vec<u8>, E>,
) {
    let Ok(v) = dec(b) else { return };
    let e1 = enc(&v).expect("a decoded value must encode");
    let v2 = dec(&e1).expect("own encoding must decode");
    let e2 = enc(&v2).expect("re-decoded value must encode");
    assert!(e1 == e2, "encoding is not canonical");
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, b)) = data.split_first() else {
        return;
    };
    match sel % 20 {
        0 => {
            // Frame header + body: never panics; an accepted frame re-encodes to exactly the bytes it consumed.
            let mut r = std::io::Cursor::new(b);
            if let Ok(f) = frame_read(&mut r) {
                let used = usize::try_from(r.position()).expect("cursor position fits usize");
                let again = frame_encode(f.ty, &f.payload).expect("accepted frame must encode");
                assert!(
                    b.get(..used) == Some(again.as_slice()),
                    "frame does not re-encode to its input"
                );
            }
        }
        1 => roundtrip(b, msg::Hello::decode, msg::Hello::encode),
        2 => roundtrip(b, msg::Welcome::decode, msg::Welcome::encode),
        3 => roundtrip(b, msg::ErrMsg::decode, msg::ErrMsg::encode),
        4 => roundtrip(b, msg::StatusReply::decode, msg::StatusReply::encode),
        5 => roundtrip(b, msg::decode_list, |v| msg::encode_list(v)),
        6 => roundtrip(
            b,
            |b| msg::decode_data(b, true),
            |(d, h)| msg::encode_data(d, Some(*h)),
        ),
        7 => roundtrip(
            b,
            |b| msg::decode_data(b, false),
            |(d, _)| msg::encode_data(d, None),
        ),
        8 => roundtrip(b, msg::GrantCreate::decode, msg::GrantCreate::encode),
        9 => roundtrip(
            b,
            |b| msg::decode_grant(b, true),
            |(id, s)| msg::encode_grant(id, Some(*s)),
        ),
        10 => roundtrip(
            b,
            |b| msg::decode_grant(b, false),
            |(id, _)| msg::encode_grant(id, None),
        ),
        11 => roundtrip(b, msg::decode_deny, |id| msg::encode_deny(id.as_ref())),
        12 => roundtrip(b, msg::decode_pending, |v| msg::encode_pending(v)),
        13 => roundtrip(b, msg::Approve::decode, msg::Approve::encode),
        14 => roundtrip(b, msg::decode_request_handle, |(h, w)| {
            msg::encode_request_handle(h, w.as_deref())
        }),
        15 => roundtrip(b, msg::UiCall::decode, msg::UiCall::encode),
        16 => roundtrip(b, msg::decode_ui_reply, |(s, body)| {
            msg::encode_ui_reply(*s, body)
        }),
        17 => roundtrip(b, msg::decode_enroll, |(l, p)| {
            msg::encode_enroll(l, p.as_ref())
        }),
        18 => roundtrip(b, msg::decode_launched, |(port, t)| {
            msg::encode_launched(*port, t.as_ref())
        }),
        _ => {
            let Some((tag, b)) = b.split_first_chunk::<2>() else {
                return;
            };
            let tag = u16::from_le_bytes(*tag);
            roundtrip(b, |b| msg::decode_u32(b, tag), |v| msg::encode_u32(tag, *v));
        }
    }
});
