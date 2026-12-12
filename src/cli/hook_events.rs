//! `keygent hook prompt` (UserPromptSubmit) and `keygent hook post` (PostToolUse), SPEC §5.10, ADR 0026. Both run
//! first and hand only a safe payload to the hooks chained behind them (ADR 0002): observers such as lean-ctx's
//! `observe` never see a raw secret that keygent could catch.
//!
//! - **prompt:** **never blocked** (owner decision, v0.1.2): what the human types is theirs to send. keygent protects
//!   what the *agent* runs and reads, not the human's own prompts. The prompt is still checked against every vault value
//!   (broker `RedactExpose`), so a stored value typed into a prompt marks that handle `exposed` (rotate it if that
//!   matters), and a hit adds one line of context telling the agent to use `{{keygent:<handle>}}` instead of the raw
//!   value. If the check itself fails, the prompt still goes through. There is no override prefix (none is needed).
//! - **post:** every string inside `tool_response` is redacted the same way. Only string values change, so the
//!   replacement has exactly the tool's own shape, which is what Claude Code validates (`updatedToolOutput`, verified
//!   on 2.1.332 for Bash and Read). Chained hooks get the redacted response.
//! - **Sealed or unreachable broker:** vault values can't be matched; the generic detectors (AWS, GitHub, Stripe,
//!   Slack, JWT, PEM shapes) still run locally, with a redactor that holds no vault values.
//!
//! **T1** for the prompt path (the human typed it; the agent can't). **T2** limits: `updatedToolOutput` changes what
//! the model sees, not the transcript Claude Code writes, and a value transformed beyond the redactor's encodings
//! passes (THREATS known gaps).

use super::client;
use super::hook::{
    Chained, Out, Ran, Step, common_fields, emit, parse_chain, read_input, run_spec, step,
};
use crate::error::Error;
use crate::hook::json::Value;
use crate::platform;
use crate::proto::frame::ty;
use crate::proto::msg::{self, Class};

/// Largest piece sent to the broker in one `Redact` (its limit is 1 MiB).
const CHUNK: usize = 768 * 1024;

/// Context for the agent when a prompt contains a secret-looking value (the prompt itself is never blocked).
const PROMPT_NOTE: &str = "keygent: this prompt contains a secret value. Never repeat it in commands, files or output; \
                           refer to stored secrets as {{keygent:<handle>}} (names: keygent ls).";

/// Shown in place of a string keygent could not check although the vault is unsealed (fail closed).
const WITHHELD: &str =
    "\u{2039}keygent: withheld \u{2014} redaction failed, run 'keygent doctor'\u{203a}";

/// Where redaction happens. Decided by the first request: a broker that answers means vault mode for the rest.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Unknown,
    /// Unsealed: every string must go through the broker (one request per connection); failure withholds.
    Vault,
    /// Sealed or no broker: the generic detectors only (no vault values exist outside the broker).
    Local,
}

/// Redacts text: through the broker when unsealed (vault values + generic detectors), else locally (generic only).
struct Scanner {
    dirs: Option<platform::Dirs>,
    mode: Mode,
    local: Option<crate::redact::Redactor>,
}

impl Scanner {
    fn new() -> Scanner {
        let dirs = platform::dirs().ok();
        let mode = if dirs.is_some() {
            Mode::Unknown
        } else {
            Mode::Local
        };
        Scanner {
            dirs,
            mode,
            local: None,
        }
    }

    /// The redacted text and how many matches it had.
    fn redact(&mut self, text: &str) -> (String, u64) {
        let mut out = Vec::with_capacity(text.len());
        let mut hits = 0u64;
        for chunk in text.as_bytes().chunks(CHUNK) {
            match self.redact_chunk(chunk) {
                Some((r, h)) => {
                    out.extend_from_slice(&r);
                    hits = hits.saturating_add(h);
                }
                // the vault is unsealed but this text couldn't be checked: withhold all of it
                None => return (WITHHELD.to_owned(), hits.saturating_add(1)),
            }
        }
        (String::from_utf8_lossy(&out).into_owned(), hits)
    }

    /// `None` = must be withheld (the broker answered before, and redaction failed now).
    fn redact_chunk(&mut self, data: &[u8]) -> Option<(Vec<u8>, u64)> {
        if let (Some(d), true) = (&self.dirs, self.mode != Mode::Local) {
            let payload = msg::encode_data(data, None).ok()?;
            // one retry: a seal or a rate limit in between is rare, and either way we fail closed
            for _ in 0..2 {
                match client::connect(d, Class::Hook) {
                    Ok(mut c) => {
                        // hits on vault values also mark those handles exposed (SPEC §6.4)
                        let r = c.request(ty::REDACT_EXPOSE, &payload).and_then(|f| {
                            msg::decode_data(&f.payload, true).map_err(|_| Error::BrokerUnverified)
                        });
                        if let Ok((out, hits)) = r {
                            self.mode = Mode::Vault;
                            return Some((out, u64::from(hits)));
                        }
                    }
                    // no broker at all on the first try: sealed, so the local detectors decide
                    Err(Error::Sealed) if self.mode == Mode::Unknown => {
                        self.mode = Mode::Local;
                        break;
                    }
                    Err(_) => {}
                }
            }
            if self.mode != Mode::Local {
                return None;
            }
        }
        if self.local.is_none() {
            self.local = crate::redact::Redactor::new(std::iter::empty()).ok();
        }
        // sealed: no vault values exist outside the broker; the generic detectors are all there is
        Some(match &self.local {
            Some(r) => r.redact_all(data),
            None => (data.to_vec(), 0),
        })
    }
}

/// Keys whose value names a block's shape (`"type":"text"`, `"media_type":"image/png"`), not its content.
const SHAPE_KEYS: &[&str] = &["type", "media_type", "mimeType"];

/// A protocol label: a lowercase word (`text`, `tool_reference`) or a MIME type (`image/png`). No secret has this
/// shape, and the API rejects a block whose label changed: a withheld `type` once made it refuse every later request
/// of the session. Any other value under a shape key is scanned like the rest.
fn is_label(s: &str) -> bool {
    let word = |w: &str, extra: &[u8]| {
        w.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && w.bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_' || extra.contains(&b))
    };
    s.len() <= 64
        && match s.split_once('/') {
            None => word(s, &[]),
            Some((top, sub)) => word(top, b"-") && word(sub, b"0123456789.+-"),
        }
}

/// Shown in place of a whole non-text content block (image, document…) that held a match or could not be checked:
/// its own fields can't carry a notice and stay valid.
const BLOCK_WITHHELD: &str = "\u{2039}keygent: content block withheld \u{2014} it held a secret or could not be checked\u{203a}";

/// Redact every string inside `v` in place; returns the number of matches. Shape labels are kept, so the result
/// keeps the tool's own shape (`updatedToolOutput` must, and so must the content blocks Claude Code sends on).
fn scrub(v: &mut Value, s: &mut Scanner) -> u64 {
    match v {
        Value::Str(text) => {
            let (out, hits) = s.redact(text);
            if hits > 0 {
                *text = out;
            }
            hits
        }
        Value::Arr(a) => a
            .iter_mut()
            .map(|x| {
                let hits = scrub(x, s);
                // an MCP-style content block other than text: replace the whole block with a valid text block
                let non_text = x
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t != "text" && is_label(t));
                if hits > 0 && non_text {
                    *x = Value::Obj(vec![
                        ("type".into(), Value::str("text")),
                        ("text".into(), Value::str(BLOCK_WITHHELD)),
                    ]);
                }
                hits
            })
            .fold(0, u64::saturating_add),
        Value::Obj(m) => m
            .iter_mut()
            .map(|(k, x)| match x {
                Value::Str(t) if SHAPE_KEYS.contains(&k.as_str()) && is_label(t) => 0,
                _ => scrub(x, s),
            })
            .fold(0, u64::saturating_add),
        _ => 0,
    }
}

/// The prompt step: keygent never blocks the prompt; on a hit it adds one line of context for the agent. Then the chain
/// runs on the original payload (a chained hook may still block on its own terms).
fn compose_prompt(
    input: &Value,
    hits: u64,
    chain: &[Chained],
    run: &mut dyn FnMut(&Value, &str) -> Option<Ran>,
) -> Out {
    let mut context: Vec<String> = Vec::new();
    if hits > 0 {
        context.push(PROMPT_NOTE.to_owned());
    }
    let mut extra: Vec<(String, Value)> = Vec::new();
    for c in chain {
        match step(&c.hook, input, run) {
            Step::Skip => {}
            Step::Block(msg) => return Out::Block(msg),
            // plain stdout from a UserPromptSubmit hook is added as context by Claude Code
            Step::Text(t) => context.push(t),
            Step::Json(v) => {
                if v.get("decision").and_then(Value::as_str) == Some("block") {
                    return Out::Json(Some(v));
                }
                common_fields(&v, &mut extra);
                if let Some(c) = v
                    .get("hookSpecificOutput")
                    .and_then(|h| h.get("additionalContext"))
                    .and_then(Value::as_str)
                {
                    context.push(c.to_owned());
                }
            }
        }
    }
    finish("UserPromptSubmit", None, None, context, extra)
}

/// The post step: keygent's redaction first, then the chain on the redacted payload.
fn compose_post(
    input: &Value,
    redacted: Option<Value>,
    chain: &[Chained],
    run: &mut dyn FnMut(&Value, &str) -> Option<Ran>,
    rescrub: &mut dyn FnMut(&mut Value) -> u64,
) -> Out {
    let tool = input
        .get("tool_name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut payload = input.clone();
    if let Some(r) = &redacted {
        payload.set("tool_response", r.clone());
    }
    let mut updated = redacted;
    let mut block: Option<Value> = None;
    let mut context: Vec<String> = Vec::new();
    let mut extra: Vec<(String, Value)> = Vec::new();
    for c in chain.iter().filter(|c| c.matches(tool)) {
        match step(&c.hook, &payload, run) {
            Step::Skip | Step::Text(_) => {}
            Step::Block(msg) => return Out::Block(msg),
            Step::Json(v) => {
                if block.is_none() && v.get("decision").and_then(Value::as_str) == Some("block") {
                    block = v
                        .get("reason")
                        .cloned()
                        .or(Some(Value::str("blocked by a chained hook")));
                }
                common_fields(&v, &mut extra);
                let hso = v.get("hookSpecificOutput");
                if let Some(c) = hso
                    .and_then(|h| h.get("additionalContext"))
                    .and_then(Value::as_str)
                {
                    context.push(c.to_owned());
                }
                // keygent's redacted output wins; a chained replacement is used only when keygent changed
                // nothing, and is redacted again (it may hold text the chained tool added)
                if updated.is_none()
                    && let Some(mut u) = hso.and_then(|h| h.get("updatedToolOutput")).cloned()
                {
                    let _ = rescrub(&mut u);
                    updated = Some(u);
                }
            }
        }
    }
    finish("PostToolUse", updated, block, context, extra)
}

fn finish(
    event: &str,
    updated: Option<Value>,
    block: Option<Value>,
    context: Vec<String>,
    extra: Vec<(String, Value)>,
) -> Out {
    if updated.is_none() && block.is_none() && context.is_empty() && extra.is_empty() {
        return Out::Json(None);
    }
    let mut top: Vec<(String, Value)> = Vec::new();
    if let Some(reason) = block {
        top.push(("decision".into(), Value::str("block")));
        top.push(("reason".into(), reason));
    }
    let mut hso = vec![("hookEventName".into(), Value::str(event))];
    if let Some(u) = updated {
        hso.push(("updatedToolOutput".into(), u));
    }
    if !context.is_empty() {
        hso.push(("additionalContext".into(), Value::Str(context.join("\n"))));
    }
    top.push(("hookSpecificOutput".into(), Value::Obj(hso)));
    top.extend(extra);
    Out::Json(Some(Value::Obj(top)))
}

pub fn prompt(chain: &[String]) -> crate::error::Result<()> {
    let chain = parse_chain(chain)?;
    let Some(input) = read_input()? else {
        // unreadable input can't be checked; prompts are never blocked, so it goes through unchanged
        return Ok(());
    };
    let text = input
        .get("prompt")
        .and_then(Value::as_str)
        .unwrap_or_default();
    // no override prefix: nothing is blocked, and a leading `!` is Claude Code's shell mode anyway
    let hits = Scanner::new().redact(text).1;
    emit(compose_prompt(&input, hits, &chain, &mut run_spec))
}

pub fn post(chain: &[String]) -> crate::error::Result<()> {
    let chain = parse_chain(chain)?;
    let Some(input) = read_input()? else {
        return Ok(()); // nothing to redact that we could parse; Claude Code keeps its own output
    };
    let mut scanner = Scanner::new();
    let redacted = input
        .get("tool_response")
        .cloned()
        .and_then(|mut r| (scrub(&mut r, &mut scanner) > 0).then_some(r));
    emit(compose_post(
        &input,
        redacted,
        &chain,
        &mut run_spec,
        &mut |v| scrub(v, &mut scanner),
    ))
}

#[cfg(test)]
#[path = "hook_events_tests.rs"]
mod tests;
