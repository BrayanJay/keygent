//! Hook JSON parser (SPEC §11 fuzz list, DEPENDENCIES "hand-roll a total, capped parser"). Hook payloads come from the
//! agent, so every byte string is hostile input.
//!
//! Properties: the parser never panics or hangs; anything it accepts re-serializes (compact and pretty) to JSON it
//! accepts again, and the compact form is a fixed point.
#![no_main]

use keygent::fuzz_api::hook_json_parse as parse;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some(v) = parse(data) else { return };
    let compact = v.compact();
    let again = parse(compact.as_bytes()).expect("compact output must parse");
    assert_eq!(
        again.compact(),
        compact,
        "compact form is not a fixed point"
    );
    let pretty = parse(v.pretty().as_bytes()).expect("pretty output must parse");
    assert_eq!(pretty.compact(), compact, "pretty and compact disagree");
});
