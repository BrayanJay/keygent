//! Fragment redaction (v0.2.0, defense in depth after the full-value redactor; SPEC §5.8, THREATS "transformed
//! output"). A process that holds a value can print part of it (`head -c 20`, `cut`) or reverse it (`rev`); the
//! full-value matcher can't see either. This stage redacts every run of output that is covered by 8-byte windows of a
//! secret, read forwards or **reversed**.
//!
//! - **No secret bytes kept here.** Windows are stored only as keyed SipHash values (random key per redactor), behind a
//!   one-bit-per-window prefilter; a memory dump of this table doesn't give back the windows.
//! - **Predictable windows are skipped** (fewer than 5 distinct bytes, or fewer than two of lower/upper/digit), so
//!   ordinary text such as `postgres://` or a PEM header inside a stored value isn't redacted everywhere.
//! - **Hold-back is minimal:** only a tail that could still start a registered window waits for more input (a keyed
//!   bitset of window prefixes), so an interactive child's `Password: ` prompt is not hidden until EOF.
//! - **Limit (documented, T2):** fragments shorter than 8 bytes, or transformed beyond reversal (encodings of a slice,
//!   arithmetic), can't be told apart from normal output. The guarantee is upstream: custody gives unapproved commands
//!   only dummies, and every other command needs the human's approval of exactly what runs.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};

pub const WINDOW: usize = 8;
const PREFILTER_BITS: usize = 1 << 20;
const PREFIX_BITS: usize = 1 << 20;

pub struct Fragments {
    keyed: RandomState,
    prefilter: Vec<u64>,
    /// keyed hash of a window → handle id
    table: HashMap<u64, u32>,
    /// keyed bitset of window prefixes (1..WINDOW-1 bytes); false positives only make the stream hold longer
    prefixes: Vec<u64>,
}

fn window_ok(w: &[u8]) -> bool {
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    let (mut lower, mut upper, mut digit) = (false, false, false);
    for &b in w {
        if let Some(s) = seen.get_mut(usize::from(b))
            && !*s
        {
            *s = true;
            distinct = distinct.saturating_add(1);
        }
        match b {
            b'a'..=b'z' => lower = true,
            b'A'..=b'Z' => upper = true,
            b'0'..=b'9' => digit = true,
            _ => {}
        }
    }
    let classes = [lower, upper, digit].iter().filter(|&&c| c).count();
    distinct >= 5 && classes >= 2
}

#[inline(always)]
fn pack(w: &[u8]) -> u64 {
    match w.first_chunk::<8>() {
        Some(c) => u64::from_le_bytes(*c),
        None => 0,
    }
}

/// Up to 7 bytes, packed little-endian (zero-padded).
fn pack_short(p: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    for (d, s) in b.iter_mut().zip(p) {
        *d = *s;
    }
    u64::from_le_bytes(b)
}

#[inline(always)]
fn pre_bit(x: u64) -> usize {
    usize::try_from(x.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 44).unwrap_or(0) & (PREFILTER_BITS - 1)
}

impl Fragments {
    pub fn new() -> Fragments {
        Fragments {
            keyed: RandomState::new(),
            prefilter: vec![0u64; PREFILTER_BITS / 64],
            table: HashMap::new(),
            prefixes: vec![0u64; PREFIX_BITS / 64],
        }
    }

    fn prefix_bit(&self, p: &[u8]) -> usize {
        let h = self.keyed.hash_one((p.len(), pack_short(p)));
        usize::try_from(h >> 44).unwrap_or(0) & (PREFIX_BITS - 1)
    }

    /// Could `p` (shorter than a window) still grow into a registered window?
    #[inline]
    fn may_start(&self, p: &[u8]) -> bool {
        let bit = self.prefix_bit(p);
        self.prefixes
            .get(bit / 64)
            .is_some_and(|word| word & (1u64 << (bit % 64)) != 0)
    }

    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// Register every usable window of `value`, forwards and reversed.
    pub fn add(&mut self, value: &[u8], handle: u32) {
        let reversed: zeroize::Zeroizing<Vec<u8>> =
            zeroize::Zeroizing::new(value.iter().rev().copied().collect());
        for v in [value, reversed.as_slice()] {
            for w in v.windows(WINDOW) {
                if !window_ok(w) {
                    continue;
                }
                let x = pack(w);
                let bit = pre_bit(x);
                if let Some(word) = self.prefilter.get_mut(bit / 64) {
                    *word |= 1u64 << (bit % 64);
                }
                self.table.entry(self.keyed.hash_one(x)).or_insert(handle);
                for k in 1..WINDOW {
                    let bit = self.prefix_bit(w.get(..k).unwrap_or_default());
                    if let Some(word) = self.prefixes.get_mut(bit / 64) {
                        *word |= 1u64 << (bit % 64);
                    }
                }
            }
        }
    }

    /// The handle of a secret window starting at `w` (8 bytes), if any.
    #[inline(always)]
    fn lookup(&self, w: &[u8]) -> Option<u32> {
        let x = pack(w);
        let bit = pre_bit(x);
        if self
            .prefilter
            .get(bit / 64)
            .is_none_or(|word| word & (1u64 << (bit % 64)) == 0)
        {
            return None;
        }
        self.table.get(&self.keyed.hash_one(x)).copied()
    }
}

/// Per-stream fragment state: the last `WINDOW - 1` undecided bytes and how many of them are already covered.
#[derive(Default)]
pub struct FragStream {
    held: zeroize::Zeroizing<Vec<u8>>,
    /// Leading bytes of `held` already covered by a window (and the handle that covered them).
    covered: usize,
    handle: Option<u32>,
}

impl FragStream {
    /// Scrub `data` (already full-value redacted). Emits every decided byte to `out`, replacing covered runs with a
    /// token via `token(handle, out)`; holds the last `WINDOW - 1` bytes unless `eof`. Returns how many runs were hit.
    pub fn push(
        &mut self,
        f: &Fragments,
        data: &[u8],
        eof: bool,
        out: &mut Vec<u8>,
        token: &mut dyn FnMut(u32, &mut Vec<u8>),
    ) -> u64 {
        if f.is_empty() {
            out.extend_from_slice(&self.held);
            self.held.clear();
            out.extend_from_slice(data);
            return 0;
        }
        let mut buf: zeroize::Zeroizing<Vec<u8>> = zeroize::Zeroizing::new(Vec::with_capacity(
            self.held.len().saturating_add(data.len()),
        ));
        buf.extend_from_slice(&self.held);
        buf.extend_from_slice(data);
        let n = buf.len();
        // covered runs [start, end) with their handle, merged as they're found (usually none)
        let mut runs: Vec<(usize, usize, u32)> = Vec::new();
        if self.covered > 0
            && let Some(h) = self.handle
        {
            runs.push((0, self.covered, h));
        }
        for (s, w) in buf.windows(WINDOW).enumerate() {
            if let Some(h) = f.lookup(w) {
                let end = s.saturating_add(WINDOW);
                match runs.last_mut() {
                    Some(last) if last.1 >= s => last.1 = last.1.max(end),
                    _ => runs.push((s, end, h)),
                }
            }
        }
        // decided prefix: every window that could still cover a byte has been evaluated, and no tail position that
        // could still start a window is released
        let decided = if eof {
            n
        } else {
            (n.saturating_sub(WINDOW - 1)..n)
                .find(|&s| buf.get(s..).is_some_and(|p| f.may_start(p)))
                .unwrap_or(n)
        };
        let mut hits = 0u64;
        let mut i = 0usize;
        self.covered = 0;
        self.handle = None;
        for &(start, end, h) in &runs {
            if start >= decided {
                break;
            }
            out.extend_from_slice(buf.get(i..start).unwrap_or_default());
            token(h, out);
            hits = hits.saturating_add(1);
            i = end.min(decided);
            if end > decided {
                // the run continues into the held tail: carry how much of it is already covered
                self.covered = end.saturating_sub(decided);
                self.handle = Some(h);
            }
        }
        if i < decided {
            out.extend_from_slice(buf.get(i..decided).unwrap_or_default());
        }
        // runs starting inside the held tail are found again next time (held bytes are re-scanned)
        self.held.clear();
        self.held
            .extend_from_slice(buf.get(decided..).unwrap_or_default());
        hits
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
    use super::*;

    const SECRET: &[u8] = b"dop_v1_9f2c1a7e0b3d4c5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081926e1526e";

    fn scrub(f: &Fragments, chunks: &[&[u8]]) -> String {
        let mut s = FragStream::default();
        let mut out = Vec::new();
        for (k, c) in chunks.iter().enumerate() {
            s.push(
                f,
                c,
                k.saturating_add(1) == chunks.len(),
                &mut out,
                &mut |_, o| o.extend_from_slice(b"<R>"),
            );
        }
        String::from_utf8(out).unwrap()
    }

    fn reg() -> Fragments {
        let mut f = Fragments::new();
        f.add(SECRET, 0);
        f
    }

    #[test]
    fn slices_and_reversals_are_redacted_across_chunks() {
        let f = reg();
        let head = &SECRET[..20];
        let mid = &SECRET[25..45];
        let rev: Vec<u8> = SECRET.iter().rev().take(16).copied().collect();
        for piece in [head, mid, rev.as_slice()] {
            let mut text = b"token: ".to_vec();
            text.extend_from_slice(piece);
            text.extend_from_slice(b" done");
            // whole, and split at every position (the run must never leak across a chunk boundary)
            assert_eq!(scrub(&f, &[&text]), "token: <R> done");
            for cut in 1..text.len() {
                let out = scrub(&f, &[&text[..cut], &text[cut..]]);
                assert!(
                    !out.contains(std::str::from_utf8(&piece[..8]).unwrap()),
                    "{out}"
                );
                assert!(
                    out.starts_with("token: ") && out.ends_with(" done"),
                    "{out}"
                );
            }
        }
    }

    #[test]
    fn ordinary_text_passes_and_short_tails_are_a_documented_limit() {
        let f = reg();
        assert_eq!(
            scrub(&f, &[b"all 9 droplets active, region sgp1"]),
            "all 9 droplets active, region sgp1"
        );
        // 5 bytes: below the window, can't be told apart from normal text (THREATS known gap)
        assert_eq!(scrub(&f, &[b"1526e"]), "1526e");
    }

    #[test]
    fn predictable_windows_are_not_registered() {
        let mut f = Fragments::new();
        f.add(b"postgres://readonly:Xy7#qL2!vB9@db.internal/app", 0);
        // the scheme alone is a single class of letters: never redacted on its own
        assert_eq!(
            scrub(&f, &[b"connect via postgres:// with ssl"]),
            "connect via postgres:// with ssl"
        );
        // the password part is
        assert!(scrub(&f, &[b"pw=Xy7#qL2!vB9"]).contains("<R>"));
    }

    #[test]
    fn an_interactive_prompt_is_not_held() {
        let f = reg();
        let mut s = FragStream::default();
        let mut out = Vec::new();
        s.push(&f, b"Password: ", false, &mut out, &mut |_, o| {
            o.extend_from_slice(b"<R>")
        });
        assert_eq!(out, b"Password: ");
        // a tail that could start a window waits, then is redacted with the rest
        let mut out = Vec::new();
        s.push(&f, &SECRET[..4], false, &mut out, &mut |_, o| {
            o.extend_from_slice(b"<R>")
        });
        assert!(out.is_empty());
        s.push(&f, &SECRET[4..12], true, &mut out, &mut |_, o| {
            o.extend_from_slice(b"<R>")
        });
        assert_eq!(out, b"<R>");
    }

    #[test]
    fn the_table_holds_no_secret_bytes() {
        let f = reg();
        for k in f.table.keys() {
            for w in SECRET.windows(WINDOW) {
                assert_ne!(*k, pack(w), "a raw window was stored");
            }
        }
    }
}
