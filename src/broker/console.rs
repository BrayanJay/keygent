//! Web console, broker side (SPEC §5.11, ADR 0005, ADR 0034). The broker decides everything here; its `keygent __ui`
//! child only relays HTTP to this module over the socket.
//!
//! - **Child and origin.** The broker spawns `keygent __ui` itself, gives it a random channel key `K_ui` over a pipe,
//!   and learns its port. Passkey assertions are accepted only for origin `http://localhost:<that port>` while that
//!   child is alive; when it exits, every session, challenge and ticket is dropped (an agent that kills it and binds
//!   the port gets nothing).
//! - **Channel.** Every call carries `ui_mac(K_ui, …)` over the handshake nonces and the request; the broker's
//!   `Welcome` to a `Ui` connection proves itself with `K_ui` too, so neither side can be impersonated by another
//!   same-user process (T2) that lacks the key.
//! - **Sessions.** A passkey login (UP + UV) gives a random 32-byte token, kept only as its hash, for 15 minutes.
//! - **Actions.** Each state-changing action needs its own assertion over a single-use, 60 s challenge
//!   `H(enc("kg/v1/console") ‖ nonce ‖ action ‖ handle ‖ canonical params)`, built from the fields the broker validated.
//! - **Values never enter the page.** View, add and rotate use native dialogs (`dialog.rs`).
//! - **Enrollment** needs a passphrase proof in the terminal (`keygent passkey add`), which mints a one-time ticket.

use super::clock::Deadline;
use super::grant::State as GState;
use super::webauthn::{self, Ceremony, CoseKey, Expect};
use super::{Shared, lock, server};
use crate::crypto;
use crate::error::{Error, Result};
use crate::hook::json::{self, Value};
use crate::vault::index::{self, Mode, PasskeyRec};
use crate::vault::{Prev, Vault, audit::Record, names, strength};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const SESSION: Duration = Duration::from_secs(15 * 60);
const CHALLENGE: Duration = Duration::from_secs(60);
const TICKET: Duration = Duration::from_secs(5 * 60);
const MAX_SESSIONS: usize = 4;
const MAX_PENDING: usize = 16;
const MAX_PASSKEYS: usize = 16;
const MAX_LABEL: usize = 64;
const RP_ID: &str = "localhost";

/// The live `keygent __ui` child.
struct UiChild {
    pid: u32,
    port: u16,
    key: [u8; 32],
}

#[derive(Clone)]
enum Purpose {
    Login,
    Enroll { label: String },
    Action(Action),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Action {
    Approve {
        grant: [u8; 16],
        key: [u8; 32],
    },
    Deny {
        grant: [u8; 16],
    },
    Untrust {
        path: String,
    },
    Seal,
    Rm {
        handle: String,
    },
    Rename {
        handle: String,
        to: String,
    },
    Policy {
        handle: String,
        mode: Mode,
        custody: bool,
        hosts: Vec<String>,
    },
    Settings {
        lock_secs: u32,
    },
    View {
        handle: String,
    },
    Add {
        handle: String,
        description: String,
    },
    Rotate {
        handle: String,
    },
    /// Trust a project manifest: the bytes the human was shown are the ones hashed and recorded.
    Trust {
        path: String,
        sha256: [u8; 32],
        handles: Vec<String>,
    },
}

struct Pending {
    id: [u8; 16],
    challenge: [u8; 32],
    purpose: Purpose,
    expires: Deadline,
    session: Option<[u8; 32]>,
    /// A passphrase session: confirmed by a broker-raised OS prompt instead of a passkey assertion.
    native: bool,
}

struct Session {
    hash: [u8; 32],
    expires: Deadline,
    /// Signed in with a passkey (`true`) or with a terminal passphrase link (`false`).
    passkey: bool,
}

#[derive(Default)]
pub struct Console {
    child: Option<UiChild>,
    sessions: Vec<Session>,
    pending: Vec<Pending>,
    tickets: Vec<([u8; 16], String, Deadline)>,
    /// One-time sign-in links minted by `keygent ui --login` (passphrase proof in the terminal).
    logins: Vec<([u8; 16], Deadline)>,
}

impl Console {
    /// Drop everything tied to the current child (it exited, or a new one replaces it).
    fn reset(&mut self) {
        self.child = None;
        self.sessions.clear();
        self.pending.clear();
        self.tickets.clear();
        self.logins.clear();
    }
    fn prune(&mut self) {
        self.sessions.retain(|s| !s.expires.expired());
        self.pending.retain(|p| !p.expires.expired());
        self.tickets.retain(|t| !t.2.expired());
        self.logins.retain(|t| !t.1.expired());
    }
    fn is_passkey_session(&self, hash: &[u8; 32]) -> bool {
        self.sessions
            .iter()
            .any(|s| crypto::ct_eq(&s.hash, hash) && s.passkey)
    }
    fn origin(&self) -> Option<String> {
        self.child
            .as_ref()
            .map(|c| format!("http://localhost:{}", c.port))
    }
    fn session_ok(&mut self, token: Option<&[u8; 32]>) -> Option<[u8; 32]> {
        self.prune();
        let h = crypto::sha256(token?);
        self.sessions
            .iter()
            .any(|s| crypto::ct_eq(&s.hash, &h))
            .then_some(h)
    }
}

/// The proof a `Ui` connection's `Welcome` carries instead of the vault proof.
pub fn welcome_proof(shared: &Shared, nc: &[u8], nb: &[u8]) -> Option<[u8; 32]> {
    let key = lock(&shared.console).child.as_ref()?.key;
    crypto::ui_mac(&key, b"kg/v1/ui-broker", &[nc, nb]).ok()
}

// ── launch ─────────────────────────────────────────────────────────────────

/// Start the console child if it isn't running; returns its port. Agent-safe: it only ever shows the real console.
pub fn launch(shared: &Arc<Shared>) -> Result<u16> {
    let mut c = lock(&shared.console);
    if let Some(ch) = &c.child {
        return Ok(ch.port);
    }
    let key: [u8; 32] = crypto::random()?;
    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.arg("__ui")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(feature = "test-profile")]
    if let Some(r) = std::env::var_os("KEYGENT_TEST_ROOT") {
        cmd.env("KEYGENT_TEST_ROOT", r);
    }
    let mut child = cmd.spawn()?;
    // the key goes over the pipe, never argv or env; the child exits when this pipe closes (broker gone)
    let mut stdin = child.stdin.take().ok_or(Error::Internal(160))?;
    stdin.write_all(format!("{}\n", crypto::hex(&key)).as_bytes())?;
    let stdout = child.stdout.take().ok_or(Error::Internal(161))?;
    let port = read_port(stdout).ok_or(Error::Internal(162));
    let port = match port {
        Ok(p) => p,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    c.reset();
    c.child = Some(UiChild {
        pid: child.id(),
        port,
        key,
    });
    drop(c);
    watch(shared.clone(), child, stdin);
    Ok(port)
}

/// The child prints its port on one line within 5 s.
fn read_port(stdout: std::process::ChildStdout) -> Option<u16> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).take(16).read_line(&mut line);
        let _ = tx.send(line.trim().parse::<u16>().ok());
    });
    rx.recv_timeout(Duration::from_secs(5))
        .ok()
        .flatten()
        .filter(|&p| p != 0)
}

/// When the child exits, its origin is revoked with every session and challenge.
fn watch(shared: Arc<Shared>, mut child: Child, stdin: std::process::ChildStdin) {
    let pid = child.id();
    let _ = std::thread::Builder::new()
        .stack_size(super::THREAD_STACK)
        .spawn(move || {
            let _keep_open = stdin;
            let _ = child.wait();
            let mut c = lock(&shared.console);
            if c.child.as_ref().is_some_and(|ch| ch.pid == pid) {
                c.reset();
            }
        });
}

// ── enrollment ticket (terminal, passphrase proof) ────────────────────────

/// `keygent passkey add`: the caller already checked the passphrase proof. Returns (port, ticket).
pub fn enroll_ticket(shared: &Arc<Shared>, label: &str) -> Result<(u16, [u8; 16])> {
    if label.is_empty() || label.chars().count() > MAX_LABEL || label.chars().any(char::is_control)
    {
        return Err(Error::Usage(
            "passkey label: 1–64 characters, no control characters",
        ));
    }
    let port = launch(shared)?;
    let ticket: [u8; 16] = crypto::random()?;
    let mut c = lock(&shared.console);
    c.prune();
    if c.tickets.len() >= 4 {
        c.tickets.remove(0);
    }
    c.tickets
        .push((ticket, label.to_owned(), Deadline::after(TICKET)));
    Ok((port, ticket))
}

/// `keygent ui --login`: the caller already checked the passphrase proof. Returns (port, one-time sign-in ticket).
/// The passphrase is typed in the terminal, never in the browser (ADR 0034).
pub fn login_ticket(shared: &Arc<Shared>) -> Result<(u16, [u8; 16])> {
    let port = launch(shared)?;
    let ticket: [u8; 16] = crypto::random()?;
    let mut c = lock(&shared.console);
    c.prune();
    if c.logins.len() >= 4 {
        c.logins.remove(0);
    }
    c.logins
        .push((ticket, Deadline::after(Duration::from_secs(120))));
    Ok((port, ticket))
}

fn login_with_ticket(shared: &Shared, body: &Value) -> Reply {
    let Some(t) = field(body, "ticket")
        .and_then(unb64)
        .and_then(|t| <[u8; 16]>::try_from(t).ok())
    else {
        return fail(400, "bad ticket");
    };
    {
        let mut c = lock(&shared.console);
        c.prune();
        let Some(pos) = c.logins.iter().position(|x| crypto::ct_eq(&x.0, &t)) else {
            return fail(
                403,
                "This sign-in link expired — run 'keygent ui --login' again",
            );
        };
        c.logins.remove(pos); // single use
    }
    login(shared, false)
}

// ── API calls relayed by the child ────────────────────────────────────────

/// What a call produced: an HTTP status and JSON body, and whether to seal after replying.
pub struct Reply {
    pub status: u32,
    pub body: String,
    pub seal: bool,
}

fn ok(v: Value) -> Reply {
    Reply {
        status: 200,
        body: v.compact(),
        seal: false,
    }
}
fn fail(status: u32, msg: &str) -> Reply {
    Reply {
        status,
        body: Value::Obj(vec![("error".into(), Value::str(msg))]).compact(),
        seal: false,
    }
}
fn from_err(e: &Error) -> Reply {
    let status = match e {
        Error::Cancelled => 409,
        Error::Usage(_) | Error::NotFound(_) | Error::Exists(_) | Error::Collision(_) => 400,
        _ => 500,
    };
    fail(status, &e.to_string())
}

/// Check the channel MAC, then dispatch. `nb`/`nc` are this connection's handshake nonces.
pub fn call(shared: &Arc<Shared>, payload: &[u8], nb: &[u8], nc: &[u8]) -> Reply {
    let Ok(c) = crate::proto::msg::UiCall::decode(payload) else {
        return fail(400, "bad request");
    };
    let key = match lock(&shared.console).child.as_ref() {
        Some(ch) => ch.key,
        None => return fail(503, "console not running"),
    };
    let [p, s, b] = c.mac_fields();
    let Ok(want) = crypto::ui_mac(&key, b"kg/v1/ui-req", &[nb, nc, p, s, b]) else {
        return fail(500, "internal error");
    };
    if !crypto::ct_eq(&want, &c.mac) {
        return fail(403, "forbidden");
    }
    let body = if c.body.is_empty() {
        Value::Obj(Vec::new())
    } else {
        match json::parse(&c.body) {
            Some(v @ Value::Obj(_)) => v,
            _ => return fail(400, "bad request"),
        }
    };
    let session = c.session.as_ref();
    match c.path.as_str() {
        "/api/login/begin" => begin(shared, Purpose::Login, None),
        "/api/login/finish" => finish(shared, &body, None),
        "/api/enroll/begin" => enroll_begin(shared, &body),
        "/api/enroll/finish" => finish(shared, &body, None),
        "/api/login/ticket" => login_with_ticket(shared, &body),
        path => {
            let Some(sess) = lock(&shared.console).session_ok(session) else {
                return fail(401, "signed out");
            };
            match path {
                "/api/state" => state(shared),
                "/api/lock" => {
                    lock(&shared.console)
                        .sessions
                        .retain(|x| !crypto::ct_eq(&x.hash, &sess));
                    ok(Value::Obj(Vec::new()))
                }
                "/api/action/begin" => match parse_action(shared, &body) {
                    Ok(a) => begin(shared, Purpose::Action(a), Some(sess)),
                    Err(e) => from_err(&e),
                },
                "/api/action/finish" => finish(shared, &body, Some(sess)),
                _ => fail(404, "not found"),
            }
        }
    }
}

fn b64(s: &[u8]) -> Value {
    Value::str(&webauthn::b64url_encode(s))
}
fn field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}
fn unb64(s: &str) -> Option<Vec<u8>> {
    webauthn::b64url_decode(s.as_bytes())
}

/// The challenge for an action binds everything the broker will do.
fn action_challenge(nonce: &[u8; 16], a: &Action) -> Result<[u8; 32]> {
    let (name, handle, params) = describe(a);
    Ok(crypto::sha256(&crypto::enc(&[
        b"kg/v1/console",
        nonce,
        name.as_bytes(),
        handle.as_bytes(),
        params.as_bytes(),
    ])?))
}

/// (action, handle, canonical params) — also what the audit record shows.
fn describe(a: &Action) -> (&'static str, String, String) {
    match a {
        Action::Approve { grant, key } => (
            "approve",
            String::new(),
            format!("{}:{}", crypto::hex(grant), crypto::hex(key)),
        ),
        Action::Deny { grant } => ("deny", String::new(), crypto::hex(grant)),
        Action::Untrust { path } => ("untrust", String::new(), path.clone()),
        Action::Seal => ("seal", String::new(), String::new()),
        Action::Rm { handle } => ("rm", handle.clone(), String::new()),
        Action::Rename { handle, to } => ("rename", handle.clone(), to.clone()),
        Action::Policy {
            handle,
            mode,
            custody,
            hosts,
        } => (
            "policy",
            handle.clone(),
            format!("{}|{}|{}", mode.name(), custody, hosts.join(",")),
        ),
        Action::Settings { lock_secs } => ("settings", String::new(), lock_secs.to_string()),
        Action::View { handle } => ("view", handle.clone(), String::new()),
        Action::Add {
            handle,
            description,
        } => ("add", handle.clone(), description.clone()),
        Action::Rotate { handle } => ("rotate", handle.clone(), String::new()),
        Action::Trust { path, sha256, .. } => (
            "trust",
            String::new(),
            format!("{path}:{}", crypto::hex(sha256)),
        ),
    }
}

/// Hex digits only (`from_str_radix` alone would accept a leading `+`: two spellings of one id).
fn hex_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    crypto::unhex(s)
}

/// Validate an action request before any challenge exists: unknown or malformed requests never reach Touch ID.
fn parse_action(shared: &Shared, body: &Value) -> Result<Action> {
    let bad = Error::Usage("bad action");
    let action = field(body, "action").ok_or(Error::Usage("bad action"))?;
    let handle = field(body, "handle").unwrap_or_default().to_owned();
    let empty = Value::Obj(Vec::new());
    let params = body.get("params").unwrap_or(&empty);
    let exists =
        |h: &str| server::with_state(shared, |st| st.vault.index.get(h).is_some()).unwrap_or(false);
    let need = |h: &str| -> Result<()> {
        names::check_handle(h)?;
        if exists(h) {
            Ok(())
        } else {
            Err(Error::NotFound(h.to_owned()))
        }
    };
    Ok(match action {
        "approve" => Action::Approve {
            grant: field(params, "grant")
                .and_then(hex_array)
                .ok_or(Error::Usage("bad grant"))?,
            key: field(params, "key")
                .and_then(hex_array)
                .ok_or(Error::Usage("bad grant"))?,
        },
        "deny" => Action::Deny {
            grant: field(params, "grant")
                .and_then(hex_array)
                .ok_or(Error::Usage("bad grant"))?,
        },
        "untrust" => Action::Untrust {
            path: field(params, "path").ok_or(bad)?.to_owned(),
        },
        "seal" => Action::Seal,
        "rm" => {
            need(&handle)?;
            Action::Rm { handle }
        }
        "view" => {
            need(&handle)?;
            Action::View { handle }
        }
        "rotate" => {
            need(&handle)?;
            Action::Rotate { handle }
        }
        "rename" => {
            need(&handle)?;
            let to = field(params, "to").ok_or(bad)?.to_owned();
            names::check_handle(&to)?;
            if to == handle {
                return Err(Error::Usage("the new name is the same"));
            }
            Action::Rename { handle, to }
        }
        "policy" => {
            need(&handle)?;
            let mode = field(params, "mode")
                .and_then(Mode::parse)
                .ok_or(Error::Usage("mode: allow, confirm, approve or deny"))?;
            let custody = matches!(params.get("custody"), Some(Value::Bool(true)));
            let mut hosts = Vec::new();
            if let Some(Value::Arr(xs)) = params.get("hosts") {
                if xs.len() > 16 {
                    return Err(Error::Usage("at most 16 hosts"));
                }
                for x in xs {
                    let h = x.as_str().ok_or(Error::Usage("bad host"))?;
                    if !names::valid_host(h) {
                        return Err(Error::Usage("a host name isn't valid"));
                    }
                    if !hosts.iter().any(|y| y == h) {
                        hosts.push(h.to_owned());
                    }
                }
            }
            Action::Policy {
                handle,
                mode,
                custody,
                hosts,
            }
        }
        "settings" => {
            let n = match params.get("lockAfter") {
                Some(Value::Num(n)) => n
                    .parse::<u32>()
                    .map_err(|_| Error::Usage("bad lock setting"))?,
                _ => return Err(Error::Usage("bad lock setting")),
            };
            if !index::CONSOLE_LOCK_CHOICES.contains(&n) {
                return Err(Error::Usage("lock: 0, 30, 60, 300 or 900 seconds"));
            }
            Action::Settings { lock_secs: n }
        }
        "add" => {
            names::check_handle(&handle)?;
            if exists(&handle) {
                return Err(Error::Exists(handle));
            }
            let description = field(params, "description").unwrap_or_default().to_owned();
            if description.chars().count() > names::MAX_DESCRIPTION_CHARS
                || description.chars().any(char::is_control)
            {
                return Err(Error::Usage("description: up to 200 characters"));
            }
            Action::Add {
                handle,
                description,
            }
        }
        "trust" => {
            // the broker reads the manifest once; the hash of exactly these bytes is what the approval binds
            let dir = field(params, "path").ok_or(Error::Usage("bad project path"))?;
            let dir = std::path::Path::new(dir);
            if !dir.is_absolute() {
                return Err(Error::Usage("give the project's full path"));
            }
            let m = crate::policy::manifest::find(dir).ok_or(Error::NoManifest)?;
            let entries = m.entries.clone().map_err(Error::BadManifest)?;
            let path = m.path.to_str().ok_or(Error::NoManifest)?.to_owned();
            Action::Trust {
                path,
                sha256: m.sha256,
                handles: entries.into_iter().map(|e| e.handle).collect(),
            }
        }
        _ => return Err(bad),
    })
}

/// What the page shows before Touch ID for a trust request: the full manifest text and its hash.
fn trust_preview(a: &Action) -> Option<Vec<(String, Value)>> {
    let Action::Trust { path, sha256, .. } = a else {
        return None;
    };
    let bytes = crate::policy::manifest::find(std::path::Path::new(path).parent()?)?.bytes;
    Some(vec![
        ("path".into(), Value::str(path)),
        ("sha256".into(), Value::str(&crypto::hex(sha256))),
        (
            "manifest".into(),
            Value::str(&String::from_utf8_lossy(&bytes)),
        ),
    ])
}

/// Issue a challenge (login, enrollment or action).
fn begin(shared: &Shared, purpose: Purpose, session: Option<[u8; 32]>) -> Reply {
    let creds = server::with_state(shared, |st| {
        st.vault
            .index
            .passkeys
            .iter()
            .map(|p| b64(&p.credential_id))
            .collect::<Vec<_>>()
    })
    .unwrap_or_default();
    // a passphrase-signed-in session confirms actions with a broker-raised OS prompt, not a passkey
    let native = session.is_some_and(|s| !lock(&shared.console).is_passkey_session(&s));
    if !native && !matches!(purpose, Purpose::Enroll { .. }) && creds.is_empty() {
        return fail(
            409,
            "No passkey yet — run 'keygent passkey add', or 'keygent ui --login' to use your passphrase",
        );
    }
    let (Ok(id), Ok(nonce)) = (crypto::random::<16>(), crypto::random::<16>()) else {
        return fail(500, "internal error");
    };
    let challenge = match &purpose {
        Purpose::Action(a) => match action_challenge(&nonce, a) {
            Ok(c) => c,
            Err(_) => return fail(500, "internal error"),
        },
        _ => match crypto::random::<32>() {
            Ok(c) => c,
            Err(_) => return fail(500, "internal error"),
        },
    };
    let mut c = lock(&shared.console);
    c.prune();
    if c.pending.len() >= MAX_PENDING {
        c.pending.remove(0);
    }
    c.pending.push(Pending {
        id,
        challenge,
        purpose: purpose.clone(),
        expires: Deadline::after(if native {
            Duration::from_secs(150)
        } else {
            CHALLENGE
        }),
        session,
        native,
    });
    drop(c);
    let mut out = vec![
        ("id".into(), b64(&id)),
        ("challenge".into(), b64(&challenge)),
        ("credentials".into(), Value::Arr(creds)),
        ("native".into(), Value::Bool(native)),
    ];
    if let Purpose::Enroll { label } = &purpose {
        out.push(("user".into(), b64(&nonce)));
        out.push(("label".into(), Value::str(label)));
    }
    if let Purpose::Action(a) = &purpose
        && let Some(p) = trust_preview(a)
    {
        out.push(("trust".into(), Value::Obj(p)));
    }
    ok(Value::Obj(out))
}

fn enroll_begin(shared: &Shared, body: &Value) -> Reply {
    let Some(t) = field(body, "ticket")
        .and_then(unb64)
        .and_then(|t| <[u8; 16]>::try_from(t).ok())
    else {
        return fail(400, "bad ticket");
    };
    let label = {
        let mut c = lock(&shared.console);
        c.prune();
        let Some(pos) = c.tickets.iter().position(|x| crypto::ct_eq(&x.0, &t)) else {
            return fail(403, "This link expired — run 'keygent passkey add' again");
        };
        c.tickets.remove(pos).1 // single use
    };
    begin(shared, Purpose::Enroll { label }, None)
}

/// Redeem a challenge: check the passkey response, then log in, enroll or run the action.
fn finish(shared: &Arc<Shared>, body: &Value, session: Option<[u8; 32]>) -> Reply {
    let Some(id) = field(body, "id")
        .and_then(unb64)
        .and_then(|x| <[u8; 16]>::try_from(x).ok())
    else {
        return fail(400, "bad request");
    };
    let (p, origin) = {
        let mut c = lock(&shared.console);
        c.prune();
        let Some(pos) = c.pending.iter().position(|p| crypto::ct_eq(&p.id, &id)) else {
            return fail(403, "This request expired — try again");
        };
        let p = c.pending.remove(pos); // single use, whatever happens next
        let Some(origin) = c.origin() else {
            return fail(503, "console not running");
        };
        (p, origin)
    };
    if p.session.is_some() && p.session != session {
        return fail(403, "forbidden");
    }
    // passphrase session: the broker's own helper raises the OS prompt (Touch ID / login password / fingerprint)
    if p.native {
        let Purpose::Action(a) = &p.purpose else {
            return fail(403, "forbidden");
        };
        let (name, handle, _) = describe(a);
        let text = format!("keygent console: {name} {handle}");
        if !super::native::confirm(shared, text.trim_end()) {
            audit_simple(shared, "console_auth_fail", None);
            return fail(403, "Not confirmed");
        }
        return perform(shared, a);
    }
    let empty = Value::Obj(Vec::new());
    let proof = body.get("proof").unwrap_or(&empty);
    let get = |k: &str| field(proof, k).and_then(unb64);
    match &p.purpose {
        Purpose::Enroll { label } => {
            let (Some(att), Some(cd)) = (get("attestation"), get("clientData")) else {
                return fail(400, "bad request");
            };
            let e = Expect {
                ceremony: Ceremony::Create,
                challenge: &p.challenge,
                origin: &origin,
                rp_id: RP_ID,
            };
            let reg = match webauthn::verify_registration(&att, &cd, &e) {
                Ok(r) => r,
                Err(_) => return fail(403, "The passkey couldn't be verified"),
            };
            let label = label.clone();
            let r = server::with_state(shared, |st| {
                if st.vault.index.passkeys.len() >= MAX_PASSKEYS {
                    return Err(Error::Usage("too many passkeys — remove one first"));
                }
                if st
                    .vault
                    .index
                    .passkeys
                    .iter()
                    .any(|k| k.credential_id == reg.credential_id)
                {
                    return Err(Error::Exists(label.clone()));
                }
                let mut rec = Record::new("passkey_add");
                rec.channel = Some("console");
                shared.write_vault(st, &rec, |v| {
                    v.index.passkeys.push(PasskeyRec {
                        credential_id: reg.credential_id.clone(),
                        cose_pubkey: [reg.key.x.as_slice(), reg.key.y.as_slice()].concat(),
                        sign_count: reg.sign_count,
                        label,
                        created_at: crate::vault::now(),
                    });
                    Ok(Prev::Keep)
                })
            });
            match r {
                Some(Ok(())) => ok(Value::Obj(vec![("added".into(), Value::Bool(true))])),
                Some(Err(e)) => from_err(&e),
                None => fail(503, "vault sealed"),
            }
        }
        Purpose::Login | Purpose::Action(_) => {
            let (Some(cred), Some(cd), Some(ad), Some(sig)) = (
                get("id"),
                get("clientData"),
                get("authData"),
                get("signature"),
            ) else {
                return fail(400, "bad request");
            };
            let e = Expect {
                ceremony: Ceremony::Get,
                challenge: &p.challenge,
                origin: &origin,
                rp_id: RP_ID,
            };
            let checked = server::with_state(shared, |st| {
                let pos = st
                    .vault
                    .index
                    .passkeys
                    .iter()
                    .position(|k| k.credential_id == cred)?;
                let k = st.vault.index.passkeys.get(pos)?;
                let key = cose_key(&k.cose_pubkey)?;
                let count =
                    webauthn::verify_assertion(&key, k.sign_count, &ad, &cd, &sig, &e).ok()?;
                Some((pos, k.sign_count, count))
            })
            .flatten();
            let Some((pos, old, count)) = checked else {
                audit_simple(shared, "console_auth_fail", None);
                return fail(403, "Touch ID check failed");
            };
            if count != old {
                // the counter only moves forward; a failure to persist it seals (fail closed)
                let _ = server::with_state(shared, |st| {
                    let mut rec = Record::new("passkey_counter");
                    rec.channel = Some("console");
                    shared.write_vault(st, &rec, |v| {
                        if let Some(k) = v.index.passkeys.get_mut(pos) {
                            k.sign_count = count;
                        }
                        Ok(Prev::Keep)
                    })
                });
            }
            match &p.purpose {
                Purpose::Login => login(shared, true),
                Purpose::Action(a) => perform(shared, a),
                Purpose::Enroll { .. } => fail(500, "internal error"),
            }
        }
    }
}

fn cose_key(stored: &[u8]) -> Option<CoseKey> {
    let (x, y) = stored.split_at_checked(32)?;
    Some(CoseKey {
        x: x.try_into().ok()?,
        y: y.try_into().ok()?,
    })
}

fn audit_simple(shared: &Shared, event: &'static str, handle: Option<&str>) {
    let _ = server::with_state(shared, |st| {
        let mut r = Record::new(event);
        r.channel = Some("console");
        if let Some(h) = handle {
            r.handles = vec![h.to_owned()];
        }
        st.audit(&shared.dirs, &r)
    });
}

/// Start a session. `passkey`: signed in with a passkey (actions need assertions) or with the terminal passphrase
/// link (actions need a broker-raised OS prompt).
fn login(shared: &Shared, passkey: bool) -> Reply {
    let Ok(token) = crypto::random::<32>() else {
        return fail(500, "internal error");
    };
    {
        let mut c = lock(&shared.console);
        c.prune();
        if c.sessions.len() >= MAX_SESSIONS {
            c.sessions.remove(0);
        }
        c.sessions.push(Session {
            hash: crypto::sha256(&token),
            expires: Deadline::after(SESSION),
            passkey,
        });
    }
    audit_simple(
        shared,
        if passkey {
            "console_login"
        } else {
            "console_login_passphrase"
        },
        None,
    );
    ok(Value::Obj(vec![
        ("token".into(), b64(&token)),
        (
            "method".into(),
            Value::str(if passkey { "passkey" } else { "passphrase" }),
        ),
    ]))
}

// ── actions (each already approved by its own assertion) ──────────────────

fn record<'a>(event: &'a str, handles: Vec<String>) -> Record<'a> {
    let mut r = Record::new(event);
    r.channel = Some("console");
    r.handles = handles;
    r
}

fn perform(shared: &Arc<Shared>, a: &Action) -> Reply {
    let done = |r: Option<Result<()>>| match r {
        Some(Ok(())) => ok(Value::Obj(Vec::new())),
        Some(Err(e)) => from_err(&e),
        None => fail(503, "vault sealed"),
    };
    match a {
        Action::Approve { grant, key } => {
            let r = server::with_state(shared, |st| {
                server::approve_pending(shared, st, grant, key, false, "console")
            });
            shared.decided.notify_all();
            done(r)
        }
        Action::Deny { grant } => {
            let _ = server::with_state(shared, |st| {
                server::deny_pending(shared, st, grant, "console")
            });
            shared.decided.notify_all();
            ok(Value::Obj(Vec::new()))
        }
        Action::Untrust { path } => done(server::with_state(shared, |st| {
            let mut rec = record("untrust", Vec::new());
            rec.cwd = Some(path.clone());
            shared.write_vault(st, &rec, |v| {
                v.index
                    .trusted_manifests
                    .retain(|t| &t.canonical_path != path);
                Ok(Prev::Keep)
            })
        })),
        Action::Seal => Reply {
            seal: true,
            ..ok(Value::Obj(Vec::new()))
        },
        Action::Rm { handle } => done(server::with_state(shared, |st| {
            shared.write_vault(st, &record("rm", vec![handle.clone()]), |v| {
                if v.index.get(handle).is_none() {
                    return Err(Error::NotFound(handle.clone()));
                }
                v.index.handles.retain(|r| &r.handle != handle);
                v.remove_entry(handle);
                Ok(Prev::Drop)
            })
        })),
        Action::Rename { handle, to } => done(server::with_state(shared, |st| {
            shared.write_vault(
                st,
                &record("rename", vec![handle.clone(), to.clone()]),
                |v| rename(v, handle, to),
            )
        })),
        Action::Policy {
            handle,
            mode,
            custody,
            hosts,
        } => done(server::with_state(shared, |st| {
            shared.write_vault(st, &record("edit", vec![handle.clone()]), |v| {
                let r = v
                    .index
                    .get_mut(handle)
                    .ok_or_else(|| Error::NotFound(handle.clone()))?;
                r.mode = *mode;
                r.custody = *custody && r.binding == index::Binding::Env;
                r.hosts = hosts.clone();
                Ok(Prev::Drop)
            })
        })),
        Action::Settings { lock_secs } => done(server::with_state(shared, |st| {
            shared.write_vault(st, &record("edit", Vec::new()), |v| {
                v.index.security.console_lock_secs = *lock_secs;
                Ok(Prev::Keep)
            })
        })),
        Action::Trust {
            path,
            sha256,
            handles,
        } => done(server::with_state(shared, |st| {
            let mut rec = record("trust", handles.clone());
            rec.cwd = Some(path.clone());
            shared.write_vault(st, &rec, |v| {
                // the manifest must still be exactly what the human approved
                let now = crate::policy::manifest::find(
                    std::path::Path::new(path)
                        .parent()
                        .ok_or(Error::NoManifest)?,
                )
                .ok_or(Error::NoManifest)?;
                if !crypto::ct_eq(&now.sha256, sha256) {
                    return Err(Error::Policy(crate::error::PolicyMsg::Changed));
                }
                v.index
                    .trusted_manifests
                    .retain(|t| &t.canonical_path != path);
                v.index.trusted_manifests.push(index::TrustRec {
                    canonical_path: path.clone(),
                    sha256: *sha256,
                    trusted_at: crate::vault::now(),
                });
                Ok(Prev::Drop)
            })
        })),
        Action::View { handle } => {
            let value = server::with_state(shared, |st| {
                let v = st.vault.read_entry(handle)?;
                st.audit(&shared.dirs, &record("reveal", vec![handle.clone()]))?;
                Ok::<_, Error>(v)
            });
            match value {
                Some(Ok(v)) => match super::dialog::show(shared, handle, v) {
                    Ok(()) => ok(Value::Obj(vec![(
                        "message".into(),
                        Value::str("Shown in a native window"),
                    )])),
                    Err(e) => from_err(&e),
                },
                Some(Err(e)) => from_err(&e),
                None => fail(503, "vault sealed"),
            }
        }
        Action::Add {
            handle,
            description,
        } => {
            let value = match super::dialog::ask(shared, handle, false) {
                Ok(v) => v,
                Err(e) => return from_err(&e),
            };
            done(server::with_state(shared, |st| {
                shared.write_vault(st, &record("add", vec![handle.clone()]), |v| {
                    add(v, handle, description, value)
                })
            }))
        }
        Action::Rotate { handle } => {
            let value = match super::dialog::ask(shared, handle, true) {
                Ok(v) => v,
                Err(e) => return from_err(&e),
            };
            done(server::with_state(shared, |st| {
                shared.write_vault(st, &record("rotate", vec![handle.clone()]), |v| {
                    rotate(v, handle, value)
                })
            }))
        }
    }
}

// The same checks and steps as the terminal commands (`cli/cmds.rs` add / rotate / rename).
fn add(v: &mut Vault, handle: &str, description: &str, value: crypto::Secret) -> Result<Prev> {
    crate::vault::check_new_handle(&v.index, handle)?;
    strength::check_secret(value.expose())?;
    crate::vault::check_redactor_cap(v, &[value.expose()])?;
    let env = names::default_env_name(handle);
    let mut rec = index::new_handle(
        handle,
        &env,
        description,
        v.index.security.default_mode,
        crate::vault::now(),
    );
    rec.custody = !value.expose().iter().any(|&c| c < 0x20 || c == 0x7f);
    // a custody token only ever reaches commands as a dummy, so it starts prompt-free (as `keygent add`)
    if rec.custody && rec.mode == Mode::Approve {
        rec.mode = Mode::Allow;
    }
    v.index.handles.push(rec);
    v.put_entry(handle, 1, &value)?;
    Ok(Prev::Keep)
}

fn rotate(v: &mut Vault, handle: &str, new: crypto::Secret) -> Result<Prev> {
    let now = crate::vault::now();
    v.index.expire_previous(now);
    strength::check_secret(new.expose())?;
    let current = v.read_entry(handle)?;
    if new.ct_eq(current.expose()) {
        return Err(Error::Usage("the new value equals the current one"));
    }
    crate::vault::check_redactor_cap(v, &[new.expose()])?;
    let rec = v
        .index
        .get_mut(handle)
        .ok_or_else(|| Error::NotFound(handle.to_owned()))?;
    let version = rec.version.checked_add(1).ok_or(Error::Damaged)?;
    rec.version = version;
    rec.rotated_at = now;
    rec.previous_value = Some(current);
    rec.previous_version_until = Some(now.saturating_add(index::PREVIOUS_KEEP_SECS));
    rec.exposed = false;
    v.put_entry(handle, version, &new)?;
    Ok(Prev::Drop)
}

fn rename(v: &mut Vault, old: &str, new: &str) -> Result<Prev> {
    if v.index.get(new).is_some() {
        return Err(Error::Exists(new.to_owned()));
    }
    if let Some(other) = names::collision(
        new,
        v.index
            .handles
            .iter()
            .map(|r| r.handle.as_str())
            .filter(|h| *h != old),
    ) {
        return Err(Error::Collision(other.to_owned()));
    }
    let value = v.read_entry(old)?;
    let rec = v
        .index
        .get_mut(old)
        .ok_or_else(|| Error::NotFound(old.to_owned()))?;
    rec.handle = new.to_owned();
    let version = rec.version;
    v.remove_entry(old);
    v.put_entry(new, version, &value)?;
    Ok(Prev::Keep)
}

// ── state (metadata only) ──────────────────────────────────────────────────

fn num(n: impl ToString) -> Value {
    Value::Num(n.to_string())
}

fn state(shared: &Shared) -> Reply {
    let built = server::with_state(shared, |st| {
        super::grant::prune(&mut st.grants);
        let ix = &st.vault.index;
        let lock_secs = ix.security.console_lock_secs;
        let handles = ix
            .handles
            .iter()
            .map(|r| {
                Value::Obj(vec![
                    ("handle".into(), Value::str(&r.handle)),
                    ("env".into(), Value::str(&r.env_name)),
                    ("description".into(), Value::str(&r.description)),
                    ("mode".into(), Value::str(r.mode.name())),
                    ("custody".into(), Value::Bool(r.custody)),
                    (
                        "hosts".into(),
                        Value::Arr(r.hosts.iter().map(|h| Value::str(h)).collect()),
                    ),
                    ("exposed".into(), Value::Bool(r.exposed)),
                ])
            })
            .collect();
        let pending = st
            .grants
            .iter()
            // commands, and "allow this secret → this host?" requests from the custody proxy (ADR 0022 C1c); approving
            // a host request adds the host to the secret for good, so the agent isn't asked again
            .filter(|g| g.state == GState::Pending && g.wanted.is_none())
            .map(|g| {
                Value::Obj(vec![
                    ("id".into(), Value::str(&crypto::hex(&g.id))),
                    ("key".into(), Value::str(&crypto::hex(&g.key))),
                    (
                        "handles".into(),
                        Value::Arr(g.handles.iter().map(|h| Value::str(h)).collect()),
                    ),
                    ("unbound".into(), Value::Bool(g.unbound)),
                    ("cwd".into(), Value::str(&g.cwd.display().to_string())),
                    ("rendered".into(), Value::str(&g.rendered)),
                    (
                        "host".into(),
                        g.host.as_deref().map_or(Value::Null, Value::str),
                    ),
                ])
            })
            .collect();
        let projects = ix
            .trusted_manifests
            .iter()
            .map(|t| {
                Value::Obj(vec![
                    ("path".into(), Value::str(&t.canonical_path)),
                    ("trusted".into(), num(t.trusted_at)),
                ])
            })
            .collect();
        let passkeys = ix
            .passkeys
            .iter()
            .map(|p| {
                Value::Obj(vec![
                    ("label".into(), Value::str(&p.label)),
                    ("created".into(), num(p.created_at)),
                ])
            })
            .collect();
        (
            lock_secs,
            vec![
                ("handles".into(), Value::Arr(handles)),
                ("pending".into(), Value::Arr(pending)),
                ("projects".into(), Value::Arr(projects)),
                ("passkeys".into(), Value::Arr(passkeys)),
            ],
        )
    });
    let Some((lock_secs, mut out)) = built else {
        return fail(503, "vault sealed");
    };
    out.push((
        "vault".into(),
        Value::Obj(vec![
            ("secondsLeft".into(), num(shared.ttl.remaining().as_secs())),
            ("idleSeconds".into(), num(shared.idle.as_secs())),
        ]),
    ));
    out.push((
        "settings".into(),
        Value::Obj(vec![("lockAfter".into(), num(lock_secs))]),
    ));
    out.push(("audit".into(), Value::Arr(audit_tail(shared))));
    ok(Value::Obj(out))
}

/// The newest audit records (event, handles, a one-line summary, time). Commands are templates, never values.
fn audit_tail(shared: &Shared) -> Vec<Value> {
    use std::io::{Read, Seek, SeekFrom};
    const TAIL: u64 = 64 * 1024;
    let Ok(mut f) = std::fs::File::open(shared.dirs.state.join(crate::vault::audit::LOG)) else {
        return Vec::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let _ = f.seek(SeekFrom::Start(len.saturating_sub(TAIL)));
    let mut buf = Vec::new();
    let _ = f.take(TAIL).read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    // separate columns for the console's table; only fields that never carry a value (commands are templates)
    let s = |v: &Value, k: &str| field(v, k).map_or(Value::Null, Value::str);
    let mut out: Vec<Value> = text
        .lines()
        .rev()
        .filter_map(|l| json::parse(l.as_bytes()))
        .take(200)
        .filter_map(|v| {
            field(&v, "event")?;
            Some(Value::Obj(vec![
                ("event".into(), s(&v, "event")),
                ("time".into(), v.get("ts").cloned().unwrap_or(Value::Null)),
                (
                    "handles".into(),
                    v.get("handles").cloned().unwrap_or(Value::Arr(Vec::new())),
                ),
                ("cmd".into(), s(&v, "cmd")),
                ("host".into(), s(&v, "host")),
                ("cwd".into(), s(&v, "cwd")),
                ("decision".into(), s(&v, "decision")),
                ("channel".into(), s(&v, "channel")),
                ("exit".into(), v.get("exit").cloned().unwrap_or(Value::Null)),
                (
                    "requests".into(),
                    v.get("requests").cloned().unwrap_or(Value::Null),
                ),
            ]))
        })
        .collect();
    out.truncate(200);
    out
}

#[cfg(test)]
#[path = "console_tests.rs"]
mod tests;
