//! `keygent __ui`: the web console's local HTTP server (SPEC §5.11, ADR 0005, ADR 0034). Spawned only by the broker.
//!
//! - **No secrets, no decisions.** This process holds no vault key and never sees a value. It serves the embedded page
//!   and relays `/api/*` calls to the broker, which checks every passkey assertion itself.
//! - **Channel key.** The broker hands `K_ui` over stdin at spawn. Before relaying anything, this process checks that the
//!   broker's `Welcome` proves `K_ui` (a squatting fake broker gets nothing), and MACs every call with it.
//! - **Loopback only**, random port. `Host` must be exactly `localhost:<port>` (DNS rebinding); `POST` needs
//!   `Origin: http://localhost:<port>`; cross-site fetches (`Sec-Fetch-Site`) are refused.
//! - **Headers:** strict CSP (`'self'` only, no inline script or style), `no-store`, `nosniff`, no framing, no referrer,
//!   same-origin isolation. The session token travels in a header the page keeps in memory — never a cookie, since
//!   cookies are shared across localhost ports.
//! - Exits when the broker goes away (stdin closes).

mod http;

use crate::cli::client;
use crate::crypto;
use crate::error::{Error, Result};
use crate::platform::{self, ipc};
use crate::proto::frame::ty;
use crate::proto::msg::{self, Class, UiCall};
use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const MAX_CONNS: usize = 16;

static INDEX: &[u8] = include_bytes!("assets/index.html.gz");
static CSS: &[u8] = include_bytes!("assets/app.css.gz");
static JS: &[u8] = include_bytes!("assets/app.js.gz");

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; \
                   base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

struct Ctx {
    key: [u8; 32],
    port: u16,
    dirs: platform::Dirs,
}

pub fn serve() -> Result<()> {
    let _ = ipc::harden_helper();
    let mut line = String::new();
    std::io::stdin().lock().take(80).read_line(&mut line)?;
    let key = unhex32(line.trim()).ok_or(Error::Usage("keygent __ui is started by the broker"))?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    let ctx = Arc::new(Ctx {
        key,
        port,
        dirs: platform::dirs()?,
    });
    let mut out = std::io::stdout();
    writeln!(out, "{port}")?;
    out.flush()?;
    // the broker keeps our stdin open; when it exits (seal), so do we
    std::thread::spawn(|| {
        let mut sink = [0u8; 64];
        while std::io::stdin().lock().read(&mut sink).is_ok_and(|n| n > 0) {}
        std::process::exit(0);
    });
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(s) = conn else { continue };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
            active.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (ctx, active) = (ctx.clone(), active.clone());
        std::thread::spawn(move || {
            handle(&ctx, s);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    crypto::unhex(s)
}

fn handle(ctx: &Ctx, mut s: TcpStream) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    let req = match http::read_request(&mut s) {
        Ok(r) => r,
        Err(http::HttpError::TooLarge) => {
            return respond(&mut s, 413, "text/plain", b"too large", false);
        }
        Err(_) => return respond(&mut s, 400, "text/plain", b"bad request", false),
    };
    // DNS rebinding: only our own host name and port
    let host = format!("localhost:{}", ctx.port);
    if req.header("host") != Some(host.as_str()) {
        return respond(&mut s, 421, "text/plain", b"wrong host", false);
    }
    if req
        .header("sec-fetch-site")
        .is_some_and(|v| v != "same-origin" && v != "none")
    {
        return respond(&mut s, 403, "text/plain", b"forbidden", false);
    }
    let path = req.path.split(['?', '#']).next().unwrap_or("/");
    match (req.method.as_str(), path) {
        ("GET", "/") => respond(&mut s, 200, "text/html; charset=utf-8", INDEX, true),
        ("GET", "/app.css") => respond(&mut s, 200, "text/css; charset=utf-8", CSS, true),
        ("GET", "/app.js") => respond(&mut s, 200, "text/javascript; charset=utf-8", JS, true),
        ("GET", "/favicon.ico") => respond(&mut s, 204, "text/plain", b"", false),
        ("GET", "/api/state") | ("POST", _) if path.starts_with("/api/") => {
            if req.method == "POST" {
                let origin = format!("http://localhost:{}", ctx.port);
                if req.header("origin") != Some(origin.as_str())
                    || !req
                        .header("content-type")
                        .is_some_and(|c| c.starts_with("application/json"))
                {
                    return respond(&mut s, 403, "text/plain", b"forbidden", false);
                }
            }
            let session = req
                .header("x-keygent-session")
                .and_then(|t| crate::broker::webauthn::b64url_decode(t.as_bytes()))
                .and_then(|t| <[u8; 32]>::try_from(t).ok());
            match relay(ctx, path, session, &req.body) {
                Ok((status, body)) => respond_api(&mut s, status, &body),
                Err(Error::Sealed) => respond_api(
                    &mut s,
                    503,
                    br#"{"error":"Vault sealed - run 'keygent unseal'"}"#,
                ),
                Err(_) => respond_api(&mut s, 502, br#"{"error":"The broker didn't answer"}"#),
            }
        }
        ("GET" | "POST", _) => respond(&mut s, 404, "text/plain", b"not found", false),
        _ => respond(&mut s, 405, "text/plain", b"method not allowed", false),
    }
}

/// One call to the broker over the socket, after checking the broker proves the channel key.
fn relay(ctx: &Ctx, path: &str, session: Option<[u8; 32]>, body: &[u8]) -> Result<(u32, Vec<u8>)> {
    let mut c = client::connect(&ctx.dirs, Class::Ui)?;
    let want = crypto::ui_mac(&ctx.key, b"kg/v1/ui-broker", &[&c.nc, &c.welcome.nonce])?;
    c.verify_broker(&want)?;
    c.set_read_timeout(Duration::from_secs(200))?;
    let mut call = UiCall {
        path: path.to_owned(),
        session,
        body: body.to_vec(),
        mac: [0; 32],
    };
    let [p, s, b] = call.mac_fields();
    call.mac = crypto::ui_mac(
        &ctx.key,
        b"kg/v1/ui-req",
        &[&c.welcome.nonce, &c.nc, p, s, b],
    )?;
    let payload = call.encode().map_err(|_| Error::TooLarge("64 KiB"))?;
    let f = c.request(ty::UI_CALL, &payload)?;
    if f.ty != ty::UI_REPLY {
        return Err(Error::Broker(0));
    }
    msg::decode_ui_reply(&f.payload).map_err(|_| Error::Broker(0))
}

fn reason(status: u32) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        421 => "Misdirected Request",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn respond_api(s: &mut TcpStream, status: u32, body: &[u8]) {
    respond(s, status, "application/json", body, false);
}

fn respond(s: &mut TcpStream, status: u32, ctype: &str, body: &[u8], gz: bool) {
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n{}Cache-Control: no-store\r\n\
         Content-Security-Policy: {CSP}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\nCross-Origin-Opener-Policy: same-origin\r\nCross-Origin-Resource-Policy: same-origin\r\n\
         Permissions-Policy: camera=(), microphone=(), geolocation=(), publickey-credentials-get=(self), publickey-credentials-create=(self)\r\n\
         Connection: close\r\n\r\n",
        reason(status),
        body.len(),
        if gz { "Content-Encoding: gzip\r\n" } else { "" },
    );
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(body);
    let _ = s.flush();
}
