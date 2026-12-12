// keygent console (SPEC §5.11, ADR 0005, ADR 0034). Plain JS, no dependencies.
// Security rules for this file:
// - page text is set only through textContent (never innerHTML), so broker data can't become markup;
// - the session token lives only in this module's memory and goes in a header, never a cookie or storage;
// - every state-changing action needs its own approval the broker checks: a passkey assertion, or (passphrase
//   sessions) the computer's own prompt raised by the broker;
// - secret values and the passphrase never pass through this page.

const HANDLE_RE = /^[a-z0-9][a-z0-9._-]{0,62}(\/[a-z0-9][a-z0-9._-]{0,62}){0,3}$/;
const HOST_RE = /^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const MODES = ["allow", "confirm", "approve", "deny"];

let token = null;
let method = "passkey"; // how this session signed in: passkey | passphrase
let state = null;

// ── DOM helpers ────────────────────────────────────────────────────────────
const $ = (id) => document.getElementById(id);
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

// Hand-drawn 24×24 line icons (no icon library).
const ICONS = {
  overview: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
  approvals: "M12 3l8 3v6c0 5-3.5 8.5-8 9-4.5-.5-8-4-8-9V6l8-3zM8.5 12l2.5 2.5 4.5-5",
  secrets: "M8 15a5 5 0 1 1 3.6-1.5L20 22M15.5 17.5l2-2M18 20l2-2",
  projects: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
  activity: "M3 12h4l3-8 4 16 3-8h4",
  settings: "M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1M15 4v4M9 10v4M17 16v4",
  lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3",
  plus: "M12 5v14M5 12h14",
  trash: "M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3",
  eye: "M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12zM12 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z",
  rotate: "M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7",
  edit: "M4 20h4L19 9l-4-4L4 16v4zM13 7l4 4",
  globe: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18",
  alert: "M12 4l9 16H3zM12 10v4M12 17h.01",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4",
  more: "M5 12h.01M12 12h.01M19 12h.01",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  x: "M6 6l12 12M18 6L6 18",
  check: "M5 12l5 5L20 7",
  clock: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2",
  terminal: "M4 5h16v14H4zM8 10l3 2-3 2M13 14h3",
  menu: "M4 7h16M4 12h16M4 17h16",
  shield: "M12 3l8 3v6c0 5-3.5 8.5-8 9-4.5-.5-8-4-8-9V6l8-3z",
};
function icon(name, cls = "size-4") {
  const NS = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(NS, "svg");
  for (const [k, v] of [["viewBox", "0 0 24 24"], ["fill", "none"], ["stroke", "currentColor"], ["stroke-width", "2"],
    ["stroke-linecap", "round"], ["stroke-linejoin", "round"], ["aria-hidden", "true"], ["class", `shrink-0 ${cls}`]]) s.setAttribute(k, v);
  const p = document.createElementNS(NS, "path");
  p.setAttribute("d", ICONS[name] || "");
  s.append(p);
  return s;
}

const badge = (text, kind = "muted") => h("span", { class: `badge badge-${kind}` }, text);
function toast(msg, kind = "success") {
  const t = h("div", { class: `card px-4 py-3 text-sm flex items-start gap-2 border-l-4 ${kind === "error" ? "border-l-destructive" : "border-l-success"}`, role: "status" },
    icon(kind === "error" ? "alert" : "check", `size-4 mt-0.5 ${kind === "error" ? "text-destructive" : "text-success"}`),
    h("span", { class: "flex-1" }, msg));
  $("toasts").append(t);
  setTimeout(() => t.remove(), 5000);
}
// Times arrive as RFC 3339 strings (audit), Unix seconds (vault) or milliseconds (preview).
const ms = (t) => (typeof t === "string" ? Date.parse(t) : typeof t === "number" ? (t < 1e12 ? t * 1000 : t) : NaN);
const ago = (t) => {
  if (Number.isNaN(ms(t))) return "";
  const s = Math.max(0, Math.round((Date.now() - ms(t)) / 1000));
  return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : s < 86400 ? `${Math.round(s / 3600)}h ago` : `${Math.round(s / 86400)}d ago`;
};
const exact = (t) => (Number.isNaN(ms(t)) ? "" : new Date(ms(t)).toLocaleString([], {
  year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }));
const left = (secs) => secs >= 3600 ? `${Math.floor(secs / 3600)}h ${Math.round((secs % 3600) / 60)}m` : `${Math.round(secs / 60)}m`;

// ── API ────────────────────────────────────────────────────────────────────
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

async function call(path, body) {
  if (globalThis.keygentDemoApi) return globalThis.keygentDemoApi(path, body);
  const res = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: { "Content-Type": "application/json", ...(token ? { "X-Keygent-Session": token } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store", credentials: "omit", redirect: "error",
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) { signOut("Session ended — sign in again"); throw new Error("signed out"); }
  if (!res.ok) throw new Error(data.error || `request failed (${res.status})`);
  return data;
}

// One passkey assertion over a broker challenge. The broker built the challenge from the action, so the signature
// approves exactly that action.
async function assertion(begin) {
  if (globalThis.keygentDemoApi) return { demo: true };
  busy++; // the Touch ID sheet takes focus: don't count that as leaving the console
  try {
    const a = await navigator.credentials.get({ publicKey: {
      challenge: unb64u(begin.challenge), rpId: "localhost", userVerification: "required", timeout: 60000,
      allowCredentials: (begin.credentials || []).map((id) => ({ type: "public-key", id: unb64u(id) })),
    } });
    return { id: b64u(a.rawId), clientData: b64u(a.response.clientDataJSON),
             authData: b64u(a.response.authenticatorData), signature: b64u(a.response.signature) };
  } finally {
    busy--;
  }
}

// Run a state-changing action: broker challenge → (optional review) → approval → broker check.
// Passkey sessions approve with Touch ID here; passphrase sessions are confirmed by the computer's own prompt, which
// the broker raises itself when we finish.
async function act(action, handle, params = {}, review) {
  const begin = await call("/api/action/begin", { action, handle, params });
  if (review) await review(begin);
  if (begin.native) {
    busy++; // the OS prompt takes focus
    try {
      return await call("/api/action/finish", { id: begin.id });
    } finally {
      busy--;
    }
  }
  const proof = await assertion(begin);
  return call("/api/action/finish", { id: begin.id, proof });
}
const waitingLabel = () => (method === "passphrase" ? "Confirm on your computer…" : "Waiting for Touch ID…");

async function refresh() {
  state = await call("/api/state");
  $("status-text").textContent = `Unsealed · ${left(state.vault.secondsLeft)} left`;
  render();
}

// ── Sign in / out ──────────────────────────────────────────────────────────
const scene = (s) => $("signin-icon").setAttribute("data-state", s);
const sleep = (t) => new Promise((r) => setTimeout(r, t));
const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
let restState = "idle"; // what the scene shows between attempts (idle or locked)

async function enterApp(done) {
  token = done.token;
  method = done.method || "passkey";
  scene("ok");
  $("signin-btn").textContent = "Unlocked";
  await sleep(reducedMotion() ? 200 : 1500); // let the auth line reach the vault
  $("signin").classList.add("hidden");
  $("app").classList.remove("hidden");
  await refresh();
  scene(restState = "idle");
}

async function signIn() {
  if (enrollTicket) return enroll();
  const btn = $("signin-btn");
  if (btn.disabled) return;
  btn.disabled = true;
  const label = btn.textContent;
  btn.textContent = "Waiting for Touch ID…";
  scene("scan");
  $("signin-msg").textContent = "";
  try {
    const begin = await call("/api/login/begin", {});
    const proof = await assertion(begin);
    await enterApp(await call("/api/login/finish", { id: begin.id, proof }));
  } catch (e) {
    $("signin-msg").textContent = e.name === "NotAllowedError" ? "Cancelled — try again" : e.message;
    scene("err");
    setTimeout(() => scene(restState), 600);
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
}

// One-time sign-in link from `keygent ui --login` (the passphrase was typed in the terminal).
async function loginLink(ticket) {
  scene("scan");
  try {
    await enterApp(await call("/api/login/ticket", { ticket }));
  } catch (e) {
    $("signin-msg").textContent = e.message;
    scene("err");
    setTimeout(() => scene(restState), 600);
  }
}

// ── Passkey enrollment (link from `keygent passkey add`, one use, 5 min) ──
let enrollTicket = null;
function readLinks() {
  const enrollM = /^#enroll=([A-Za-z0-9_-]{22})$/.exec(location.hash);
  const loginM = /^#login=([A-Za-z0-9_-]{22})$/.exec(location.hash);
  if (enrollM || loginM) history.replaceState(null, "", "/"); // tickets leave the address bar and history at once
  if (loginM) return loginLink(loginM[1]);
  if (!enrollM) return;
  enrollTicket = enrollM[1];
  $("signin-title").textContent = "Add a passkey";
  $("signin-desc").textContent = "Your terminal asked to register a passkey for this console. Touch the sensor to create it.";
  $("signin-btn").textContent = "Create passkey";
}
async function enroll() {
  const btn = $("signin-btn");
  if (btn.disabled) return;
  btn.disabled = true;
  scene("scan");
  $("signin-msg").textContent = "";
  try {
    const begin = await call("/api/enroll/begin", { ticket: enrollTicket });
    busy++;
    let cred;
    try {
      cred = await navigator.credentials.create({ publicKey: {
        rp: { id: "localhost", name: "keygent" },
        user: { id: unb64u(begin.user), name: begin.label, displayName: `keygent — ${begin.label}` },
        challenge: unb64u(begin.challenge),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
        excludeCredentials: (begin.credentials || []).map((id) => ({ type: "public-key", id: unb64u(id) })),
        attestation: "none", timeout: 60000,
      } });
    } finally {
      busy--;
    }
    await call("/api/enroll/finish", { id: begin.id, proof: {
      attestation: b64u(cred.response.attestationObject), clientData: b64u(cred.response.clientDataJSON) } });
    enrollTicket = null;
    scene("ok");
    await sleep(reducedMotion() ? 200 : 1500);
    scene(restState = "idle");
    $("signin-title").textContent = "Passkey added";
    $("signin-desc").textContent = "Sign in with it now. You can add more from your terminal.";
    $("signin-btn").textContent = "Sign in with Touch ID";
  } catch (e) {
    $("signin-msg").textContent = e.name === "NotAllowedError" ? "Cancelled — run 'keygent passkey add' again" : e.message;
    enrollTicket = null; // the ticket was single-use
    scene("err");
    setTimeout(() => scene(restState), 600);
    $("signin-btn").textContent = "Sign in with Touch ID";
  } finally {
    btn.disabled = false;
  }
}

// Drop the session everywhere: forget the token, wipe what was on screen, tell the broker (best effort; its own
// session timeout ends it anyway).
function signOut(msg, locked) {
  const t = token;
  token = null;
  state = null;
  if (t && !globalThis.keygentDemoApi) fetch("/api/lock", { method: "POST", body: "{}", keepalive: true, credentials: "omit",
    headers: { "Content-Type": "application/json", "X-Keygent-Session": t } }).catch(() => {});
  document.querySelectorAll("dialog").forEach((d) => d.remove());
  $("view").replaceChildren();
  $("nav").replaceChildren();
  $("title").textContent = "";
  $("app").classList.add("hidden");
  $("signin").classList.remove("hidden");
  $("signin-title").textContent = locked ? "Console locked" : "Welcome back";
  $("signin-desc").textContent = locked
    ? "It locked when you left the tab. Touch the sensor to unlock."
    : "Touch the sensor to open your keygent console.";
  $("signin-btn").textContent = locked ? "Unlock with Touch ID" : "Sign in with Touch ID";
  scene(restState = locked ? "locked" : "idle");
  $("signin-msg").textContent = msg || "";
}

// ── Auto-lock when the console loses focus (Settings → Lock after) ────────
let busy = 0;
let awayAt = 0;
let lockTimer = 0;
const lockAfter = () => (state ? state.settings.lockAfter : 60); // seconds; 0 = immediately
function away() {
  if (!token || busy || awayAt) return;
  awayAt = Date.now();
  clearTimeout(lockTimer);
  if (lockAfter() === 0) lockNow();
  else lockTimer = setTimeout(lockNow, lockAfter() * 1000);
}
function back() {
  // background tabs throttle timers, so measure the time away instead of trusting the timer
  if (token && awayAt && Date.now() - awayAt >= lockAfter() * 1000) lockNow();
  clearTimeout(lockTimer);
  awayAt = 0;
}
function lockNow() {
  clearTimeout(lockTimer);
  awayAt = 0;
  if (token) signOut("", true);
}

// ── Navigation ─────────────────────────────────────────────────────────────
const VIEWS = {
  overview: { title: "Overview", render: overview },
  approvals: { title: "Approvals", render: approvals },
  secrets: { title: "Secrets", render: secrets },
  projects: { title: "Projects", render: projects },
  activity: { title: "Activity", render: activity },
  settings: { title: "Settings", render: settings },
};
const LOCK_CHOICES = [[0, "Immediately"], [30, "After 30 seconds"], [60, "After 1 minute"], [300, "After 5 minutes"], [900, "After 15 minutes"]];
const lockLabel = (s) => (s === 0 ? "immediately" : s < 60 ? `after ${s}s` : `after ${s / 60}m away`);

// `#secret/<handle>[@tab]` is a detail page under Secrets; everything else is a top-level view.
function route() {
  const raw = decodeURIComponent(location.hash.slice(1));
  const m = /^secret\/(.+?)(?:@(overview|hosts|policy|usage|activity))?$/.exec(raw);
  if (m && state.handles.some((s) => s.handle === m[1])) return { name: "secrets", handle: m[1], tab: m[2] || "overview" };
  return { name: raw in VIEWS ? raw : "overview" };
}
const secretHref = (handle, tab) => `#secret/${encodeURIComponent(handle)}${tab && tab !== "overview" ? `@${tab}` : ""}`;

function render() {
  if (!state) return;
  closeRowMenus();
  const r = route();
  $("title").textContent = r.handle || VIEWS[r.name].title;
  renderNav(r.name);
  $("view").replaceChildren(r.handle ? detail(r.handle, r.tab) : VIEWS[r.name].render());
}
function renderNav(name) {
  $("nav").replaceChildren(...Object.entries(VIEWS).map(([key, v]) => {
    const count = key === "approvals" ? state.pending.length : 0;
    return h("a", { class: "nav-link", href: `#${key}`, "aria-current": key === name ? "page" : null, onclick: closeMenu },
      icon(key), v.title, count ? h("span", { class: "ml-auto badge badge-primary" }, count) : null);
  }));
}
function openMenu() { $("sidebar").classList.remove("-translate-x-full"); $("scrim").classList.remove("hidden"); }
function closeMenu() { $("sidebar").classList.add("-translate-x-full"); $("scrim").classList.add("hidden"); }

// ── Building blocks ────────────────────────────────────────────────────────
function section(title, desc, ...body) {
  return h("section", { class: "space-y-5" },
    h("div", {}, h("h2", { class: "text-2xl font-semibold tracking-tight" }, title),
      desc ? h("p", { class: "text-sm text-muted-foreground mt-1" }, desc) : null), ...body);
}
function panel(title, action, ...body) {
  return h("div", { class: "card flex flex-col min-w-0 overflow-hidden" },
    h("div", { class: "flex items-center gap-2 px-5 py-3.5 border-b" }, h("h3", { class: "font-medium" }, title),
      action ? h("div", { class: "ml-auto" }, action) : null),
    ...body);
}
const TONES = { primary: "bg-accent text-primary", success: "bg-success/15 text-success", warning: "bg-warning/15 text-warning", destructive: "bg-destructive/15 text-destructive" };
function stat(ic, tone, label, value, hint) {
  return h("div", { class: "card p-5 flex items-start gap-4" },
    h("div", { class: `size-11 rounded-xl grid place-items-center ${TONES[tone]}` }, icon(ic, "size-5")),
    h("div", { class: "min-w-0" },
      h("p", { class: "text-sm text-muted-foreground" }, label),
      h("p", { class: "mt-0.5 text-2xl font-semibold tracking-tight" }, value),
      hint ? h("p", { class: "text-xs text-muted-foreground truncate" }, hint) : null));
}
const empty = (text) => h("div", { class: "card p-10 text-center text-sm text-muted-foreground" }, text);
const link = (href, text) => h("a", { href, class: "text-sm text-primary hover:underline" }, text);
const modeKind = (m) => (m === "deny" ? "danger" : m === "allow" ? "success" : "muted");
function tags(s) {
  return h("div", { class: "flex flex-wrap gap-1.5" },
    badge(s.mode, modeKind(s.mode)),
    s.custody ? badge(`custody → ${s.hosts.length ? s.hosts.join(", ") : "no hosts yet"}`, "primary") : null,
    s.exposed ? badge("exposed", "danger") : null);
}
function iconBtn(ic, label, onclick, extra = "") {
  return h("button", { class: `btn btn-ghost btn-sm ${extra}`, title: label, "aria-label": label, onclick }, icon(ic));
}

// ── Overview ───────────────────────────────────────────────────────────────
function overview() {
  const exposed = state.handles.filter((x) => x.exposed);
  const custody = state.handles.filter((x) => x.custody);
  const ttl = Math.min(1, state.vault.secondsLeft / (8 * 3600));
  const hero = h("div", { class: "card overflow-hidden" },
    h("div", { class: "hero-bg p-6 sm:p-8 flex flex-col lg:flex-row lg:items-center gap-6" },
      h("div", { class: "flex items-center gap-4 flex-1 min-w-0" },
        h("div", { class: "size-14 rounded-2xl bg-success/15 text-success grid place-items-center" }, icon("shield", "size-7")),
        h("div", { class: "min-w-0" },
          h("p", { class: "text-sm text-muted-foreground" }, "Vault"),
          h("p", { class: "text-2xl font-semibold tracking-tight" }, "Unsealed and protecting your secrets"),
          h("p", { class: "text-sm text-muted-foreground" },
            `Seals in ${left(state.vault.secondsLeft)} · after ${Math.round(state.vault.idleSeconds / 60)}m idle · console locks ${lockLabel(lockAfter())}`),
          h("div", { class: "mt-3 h-1.5 w-full max-w-md rounded-full bg-muted overflow-hidden" },
            h("div", { class: "h-full rounded-full bg-success ttl-bar", "data-w": String(Math.round(ttl * 100)) })))),
      h("div", { class: "flex flex-wrap gap-2" },
        h("button", { class: "btn btn-primary", onclick: () => addSecret() }, icon("plus"), "Add secret"),
        h("button", { class: "btn btn-danger", onclick: (e) => sealVault(e.currentTarget) }, icon("lock"), "Seal vault"))));
  const waiting = state.pending.length
    ? h("ul", { class: "divide-y" }, ...state.pending.map((g) => h("li", { class: "flex flex-wrap items-center gap-3 px-5 py-3" },
        icon(g.host ? "globe" : "terminal", "size-4 text-muted-foreground"),
        h("div", { class: "min-w-0 flex-1" },
          h("p", { class: "font-mono text-sm truncate" }, g.host ? `${g.handles[0]} → ${g.host}` : g.rendered.split("\n")[0]),
          h("p", { class: "text-xs text-muted-foreground truncate" }, g.host ? "new host for a custody secret" : [g.handles.join(", "), g.cwd].join(" · "))),
        h("a", { class: "btn btn-primary btn-sm", href: "#approvals" }, "Review"))))
    : h("p", { class: "px-5 py-8 text-sm text-muted-foreground text-center" }, "Nothing waiting. New requests show up here and in your terminal.");
  const attention = exposed.length
    ? h("ul", { class: "divide-y" }, ...exposed.map((s) => h("li", { class: "flex items-center gap-3 px-5 py-3" },
        icon("alert", "size-4 text-destructive"),
        h("a", { href: secretHref(s.handle), class: "font-mono text-sm min-w-0 flex-1 truncate hover:text-primary" }, s.handle),
        h("button", { class: "btn btn-outline btn-sm", onclick: () => rotate(s) }, icon("rotate"), "Rotate"))))
    : h("div", { class: "px-5 py-6 flex items-center gap-3 text-sm" }, icon("check", "size-5 text-success"),
        h("span", {}, "No secret has leaked into a prompt or output."));
  const hosts = custody.length
    ? h("ul", { class: "divide-y" }, ...custody.map((s) => h("li", { class: "px-5 py-3 space-y-1.5" },
        h("a", { href: secretHref(s.handle, "hosts"), class: "font-mono text-sm hover:text-primary" }, s.handle),
        h("div", { class: "flex flex-wrap gap-1.5" }, ...(s.hosts.length ? s.hosts.map((x) => badge(x, "primary")) : [badge("no hosts yet")])))))
    : h("p", { class: "px-5 py-6 text-sm text-muted-foreground" }, "No secrets under custody.");
  return section("Overview", null, hero,
    h("div", { class: "grid gap-4 sm:grid-cols-2 xl:grid-cols-4" },
      stat("secrets", "primary", "Secrets", state.handles.length, `${custody.length} under custody`),
      stat("approvals", state.pending.length ? "warning" : "success", "Waiting for you", state.pending.length, "approval requests"),
      stat("alert", exposed.length ? "destructive" : "success", "Exposed", exposed.length, exposed.length ? "rotate these soon" : "nothing leaked"),
      stat("projects", "primary", "Trusted projects", state.projects.length, "with a .keygent.toml")),
    h("div", { class: "grid gap-4 xl:grid-cols-3 items-start" },
      h("div", { class: "grid gap-4 xl:col-span-2" },
        panel(`Waiting for you${state.pending.length ? ` (${state.pending.length})` : ""}`, link("#approvals", "All approvals"), waiting),
        panel("Recent activity", link("#activity", "View all"), activityTable(state.audit.slice(0, 8), true))),
      h("div", { class: "grid gap-4" },
        panel("Needs attention", null, attention),
        panel("Custody hosts", link("#secrets", "Secrets"), hosts))));
}

// ── Approvals (commands, and new hosts for custody secrets) ───────────────
function approvals() {
  if (!state.pending.length) return section("Approvals", "Requests from your agents.", empty("Nothing waiting. Requests show up here and in your terminal."));
  return section("Approvals", "Read the whole command before approving. Approve unlocks once you've scrolled to the end.",
    h("div", { class: "grid gap-4 2xl:grid-cols-2 items-start" }, ...state.pending.map((g) => (g.host ? hostRequest(g) : commandRequest(g)))));
}
function decide(g, approveLabel) {
  const approve = h("button", { class: "btn btn-primary", disabled: !g.host }, icon("check"), approveLabel);
  approve.addEventListener("click", () => run(approve, () => act("approve", g.handles[0], { grant: g.id, key: g.key }), "Approved"));
  const deny = h("button", { class: "btn btn-outline", onclick: (e) => run(e.currentTarget, () => act("deny", g.handles[0], { grant: g.id }), "Denied") }, icon("x"), "Deny");
  return { approve, deny };
}
function commandRequest(g) {
  const { approve, deny } = decide(g, "Approve");
  const box = h("pre", { class: "code max-h-72 overflow-auto rounded-md bg-muted p-4", tabindex: "0" }, g.rendered);
  const unlock = () => { if (box.scrollTop + box.clientHeight >= box.scrollHeight - 4) approve.disabled = false; };
  box.addEventListener("scroll", unlock);
  requestAnimationFrame(unlock);
  return h("article", { class: "card overflow-hidden" },
    h("div", { class: "px-5 py-4 border-b flex flex-wrap items-center gap-2" },
      icon("terminal", "size-4 text-muted-foreground"),
      ...g.handles.map((x) => badge(x, "primary")),
      g.unbound ? badge("⚠ runs code keygent can't fully show", "warning") : badge("bound", "success"),
      h("span", { class: "ml-auto text-xs text-muted-foreground font-mono" }, g.key.slice(0, 8))),
    h("div", { class: "p-5 space-y-3" },
      h("p", { class: "text-sm text-muted-foreground" }, "in ", h("span", { class: "font-mono text-foreground" }, g.cwd)),
      box, h("div", { class: "flex flex-wrap gap-2 justify-end" }, deny, approve)));
}
function hostRequest(g) {
  const { approve, deny } = decide(g, "Allow this host");
  return h("article", { class: "card overflow-hidden border-warning/40" },
    h("div", { class: "px-5 py-4 border-b flex items-center gap-2" }, icon("globe", "size-4 text-warning"),
      h("span", { class: "font-medium" }, "New host for a custody secret")),
    h("div", { class: "p-5 space-y-4" },
      h("p", { class: "text-sm" }, "An agent's command tried to send ",
        h("span", { class: "font-mono font-medium" }, g.handles[0]), " to ",
        h("span", { class: "font-mono font-medium text-warning" }, g.host), "."),
      h("p", { class: "text-sm text-muted-foreground" },
        "Allow it once and this host is trusted for this secret from now on — the agent isn't asked again. Deny it if you don't recognize the host."),
      h("div", { class: "flex flex-wrap gap-2 justify-end" }, deny, approve)));
}

// ── Secrets (table) ────────────────────────────────────────────────────────
function closeRowMenus() { document.querySelectorAll("[data-menu]").forEach((m) => m.classList.add("hidden")); }
function rowMenu(s) {
  const item = (ic, label, fn, danger) => h("button", { role: "menuitem", class: `w-full flex items-center gap-2 text-left px-3 py-2 text-sm rounded-md hover:bg-muted ${danger ? "text-destructive" : ""}`,
    onclick: (e) => { e.stopPropagation(); closeRowMenus(); fn(e); } }, icon(ic), label);
  const menu = h("div", { "data-menu": "", role: "menu", class: "hidden absolute right-0 top-full mt-1 z-30 w-48 card p-1 shadow-lg" },
    item("eye", "View value", () => viewValue(s)),
    item("rotate", "Rotate", () => rotate(s)),
    item("globe", "Hosts", () => { location.hash = secretHref(s.handle, "hosts"); }),
    item("settings", "Policy", () => { location.hash = secretHref(s.handle, "policy"); }),
    item("edit", "Rename", () => rename(s)),
    item("trash", "Delete", () => remove(s), true));
  const btn = h("button", { class: "btn btn-ghost btn-sm", "aria-label": `Actions for ${s.handle}`, "aria-haspopup": "menu",
    onclick: (e) => { e.preventDefault(); e.stopPropagation(); const open = menu.classList.contains("hidden"); closeRowMenus(); if (open) menu.classList.remove("hidden"); } }, icon("more"));
  return h("div", { class: "relative inline-block" }, btn, menu);
}
const viewValue = (s) => run(document.activeElement, () => act("view", s.handle), "Shown in a native window");
const rotate = (s) => run(document.activeElement, () => act("rotate", s.handle), "Rotated");

function secrets() {
  const add = h("button", { class: "btn btn-primary", onclick: () => addSecret() }, icon("plus"), "Add secret");
  if (!state.handles.length) return section("Secrets", null, h("div", { class: "flex justify-end" }, add), empty("No secrets yet."));
  const filter = h("input", { class: "input pl-9", type: "search", placeholder: "Filter by name or description", "aria-label": "Filter secrets", autocomplete: "off", spellcheck: "false" });
  const body = h("tbody", { class: "divide-y" });
  const th = (t, cls = "") => h("th", { class: `px-4 py-3 font-medium ${cls}` }, t);
  const draw = () => {
    const q = filter.value.trim().toLowerCase();
    const shown = state.handles.filter((s) => !q || s.handle.includes(q) || s.description.toLowerCase().includes(q));
    body.replaceChildren(...(shown.length ? shown.map((s) => {
      const i = s.handle.lastIndexOf("/");
      return h("tr", { class: "hover:bg-muted/40 align-middle" },
        h("td", { class: "px-4 py-3 min-w-56" },
          h("a", { href: secretHref(s.handle), class: "font-mono hover:text-primary" },
            i > 0 ? h("span", { class: "text-muted-foreground" }, s.handle.slice(0, i + 1)) : null,
            h("span", { class: "font-medium" }, i > 0 ? s.handle.slice(i + 1) : s.handle)),
          s.description ? h("p", { class: "text-xs text-muted-foreground truncate max-w-80" }, s.description) : null),
        h("td", { class: "px-4 py-3 font-mono text-xs text-muted-foreground" }, `$${s.env}`),
        h("td", { class: "px-4 py-3" }, badge(s.mode, modeKind(s.mode))),
        h("td", { class: "px-4 py-3" }, s.custody
          ? h("div", { class: "flex flex-wrap gap-1.5" }, ...(s.hosts.length ? s.hosts.map((x) => badge(x, "primary")) : [badge("no hosts yet")]))
          : h("span", { class: "text-xs text-muted-foreground" }, "off")),
        h("td", { class: "px-4 py-3" }, s.exposed ? badge("exposed", "danger") : badge("ok", "success")),
        h("td", { class: "px-4 py-3 text-right whitespace-nowrap" }, iconBtn("eye", "View value", () => viewValue(s)), rowMenu(s)));
    }) : [h("tr", {}, h("td", { class: "px-4 py-10 text-center text-muted-foreground", colspan: "6" }, `No secret matches “${filter.value}”.`))]));
  };
  filter.addEventListener("input", draw);
  draw();
  return section("Secrets", "Names and settings only. Values stay in the broker.",
    h("div", { class: "flex flex-col-reverse gap-3 sm:flex-row sm:items-center sm:justify-between" },
      h("div", { class: "relative sm:w-80" }, h("span", { class: "absolute left-3 top-2.5 text-muted-foreground" }, icon("search")), filter), add),
    h("div", { class: "card overflow-hidden" }, h("div", { class: "overflow-x-auto" },
      h("table", { class: "w-full text-sm" },
        h("thead", { class: "bg-muted/50 text-left text-xs uppercase tracking-wide text-muted-foreground" },
          h("tr", {}, th("Name"), th("Env var"), th("Mode"), th("Custody · hosts"), th("Status"), th("", "text-right"))),
        body))));
}

// Detail page with tabs (Overview · Hosts · Policy · Usage · Activity).
function detail(handle, tab) {
  const s = state.handles.find((x) => x.handle === handle);
  const parts = handle.split("/");
  const crumbs = h("nav", { class: "flex flex-wrap items-center gap-1.5 text-sm text-muted-foreground", "aria-label": "Breadcrumb" },
    h("a", { href: "#secrets", class: "hover:text-foreground" }, "Secrets"),
    ...parts.flatMap((p, i) => [h("span", { "aria-hidden": "true" }, "/"), h("span", { class: i === parts.length - 1 ? "font-mono text-foreground" : "font-mono" }, p)]));
  const head = h("div", { class: "flex flex-col gap-4 sm:flex-row sm:items-start" },
    h("div", { class: "min-w-0 flex-1 space-y-2" },
      h("h2", { class: "font-mono text-2xl font-semibold tracking-tight break-all" }, handle),
      s.description ? h("p", { class: "text-sm text-muted-foreground" }, s.description) : null, tags(s)),
    h("div", { class: "flex flex-wrap gap-2" },
      h("button", { class: "btn btn-primary", onclick: () => viewValue(s) }, icon("eye"), "View value"),
      h("button", { class: "btn btn-outline", onclick: () => rotate(s) }, icon("rotate"), "Rotate"),
      rowMenu(s)));
  const TABS = { overview: "Overview", hosts: "Hosts", policy: "Policy", usage: "Usage", activity: "Activity" };
  const tabs = h("div", { class: "flex gap-1 border-b overflow-x-auto", role: "tablist" },
    ...Object.entries(TABS).map(([k, label]) => h("a", { href: secretHref(handle, k), role: "tab", "aria-selected": k === tab ? "true" : "false",
      class: `px-3 py-2 text-sm font-medium border-b-2 -mb-px whitespace-nowrap ${k === tab ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}` }, label)));
  const body = { overview: () => detailOverview(s), hosts: () => detailHosts(s), policy: () => detailPolicy(s), usage: () => detailUsage(s),
                 activity: () => h("div", { class: "card overflow-hidden" }, activityTable(state.audit.filter((a) => a.handles?.includes(handle)))) }[tab]();
  return h("section", { class: "space-y-6" }, crumbs, head, tabs, body);
}
function rowsList(pairs) {
  return h("dl", { class: "card divide-y" }, ...pairs.map(([k, v]) => h("div", { class: "grid gap-1 px-5 py-3 sm:grid-cols-[12rem_1fr]" },
    h("dt", { class: "text-sm text-muted-foreground" }, k), h("dd", { class: "text-sm min-w-0 break-words" }, v))));
}
function detailOverview(s) {
  const recent = state.audit.filter((a) => a.handles?.includes(s.handle)).slice(0, 5);
  return h("div", { class: "grid gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)] items-start" },
    h("div", { class: "space-y-4 min-w-0" },
      s.exposed ? h("div", { class: "card p-4 border-destructive/40 bg-destructive/10 text-sm flex gap-3" }, icon("alert", "size-5 text-destructive"),
        h("div", {}, h("p", { class: "font-medium text-destructive" }, "This value was seen outside keygent"),
          h("p", { class: "mt-1 text-muted-foreground" }, "It showed up in a prompt or tool output. Rotate it to be safe."))) : null,
      rowsList([
        ["Environment variable", h("code", { class: "font-mono" }, s.env)],
        ["Mode", badge(s.mode, modeKind(s.mode))],
        ["Custody", s.custody ? "On — commands get a dummy; the real value only goes to approved hosts" : "Off — approved commands get the real value"],
        ["Approved hosts", s.hosts.length ? h("div", { class: "flex flex-wrap gap-1.5" }, ...s.hosts.map((x) => badge(x, "primary"))) : "None"],
        ["Value", "Never shown in this page. Use “View value” for a native window."],
      ])),
    h("div", { class: "space-y-4 min-w-0" },
      panel("Use it", link(secretHref(s.handle, "usage"), "More"), h("div", { class: "p-4" }, copyable("Placeholder", `{{keygent:${s.handle}}}`))),
      panel("Recent activity", link(secretHref(s.handle, "activity"), "All"), activityTable(recent, true))));
}

// Hosts: the custody proxy adds the real value only for these. Edit locally, then save once with Touch ID.
function detailHosts(s) {
  const list = [...s.hosts];
  const rows = h("ul", { class: "divide-y" });
  const save = h("button", { class: "btn btn-primary", disabled: true }, icon("check"), "Save changes");
  const dirty = () => { save.disabled = list.join(",") === s.hosts.join(","); };
  const draw = () => {
    rows.replaceChildren(...(list.length ? list.map((host, i) => {
      const view = h("div", { class: "flex items-center gap-3 px-5 py-3" }, icon("globe", "size-4 text-primary"),
        h("span", { class: "font-mono text-sm flex-1 min-w-0 truncate" }, host),
        iconBtn("edit", `Edit ${host}`, () => {
          const input = h("input", { class: "input font-mono flex-1", value: host, autocomplete: "off", spellcheck: "false" });
          const ok = () => {
            const v = input.value.trim().toLowerCase();
            if (!HOST_RE.test(v)) return toast("That isn't a valid host name", "error");
            list[i] = v; dirty(); draw();
          };
          input.addEventListener("keydown", (e) => { if (e.key === "Enter") ok(); if (e.key === "Escape") draw(); });
          view.replaceChildren(icon("globe", "size-4 text-primary"), input,
            h("button", { class: "btn btn-outline btn-sm", onclick: ok }, "Done"));
          input.focus();
        }),
        iconBtn("trash", `Remove ${host}`, () => { list.splice(i, 1); dirty(); draw(); }, "text-destructive"));
      return h("li", {}, view);
    }) : [h("li", { class: "px-5 py-6 text-sm text-muted-foreground" }, "No approved hosts yet. The first time an agent uses this secret with a new host, you're asked once.")]));
  };
  const input = h("input", { class: "input font-mono", placeholder: "api.example.com", autocomplete: "off", spellcheck: "false" });
  const add = () => {
    const v = input.value.trim().toLowerCase();
    if (!HOST_RE.test(v)) return toast("That isn't a valid host name", "error");
    if (!list.includes(v)) list.push(v);
    input.value = ""; dirty(); draw();
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") add(); });
  save.addEventListener("click", () => run(save, () => act("policy", s.handle, { mode: s.mode, custody: s.custody, hosts: list }), "Hosts saved"));
  draw();
  return h("div", { class: "space-y-4 max-w-3xl" },
    !s.custody ? h("div", { class: "card p-4 text-sm flex gap-3 border-warning/40" }, icon("alert", "size-5 text-warning"),
      h("p", {}, "Custody is off for this secret, so approved commands get the real value and hosts aren't checked. Turn custody on in Policy to use hosts.")) : null,
    panel("Approved hosts", null, rows,
      h("div", { class: "flex gap-2 p-4 border-t bg-muted/30" }, input, h("button", { class: "btn btn-outline", onclick: add }, icon("plus"), "Add"))),
    h("div", { class: "flex justify-end" }, save));
}
function detailPolicy(s) {
  const mode = h("select", { class: "input sm:max-w-xs" }, ...MODES.map((m) => h("option", { value: m, selected: m === s.mode }, m)));
  const custody = h("input", { type: "checkbox", class: "size-4 accent-[var(--primary)]", checked: s.custody });
  const save = h("button", { class: "btn btn-primary" }, icon("check"), "Save");
  save.addEventListener("click", () => run(save, () => act("policy", s.handle, { mode: mode.value, custody: custody.checked, hosts: s.hosts }), "Policy saved"));
  return h("div", { class: "card p-5 space-y-5 max-w-2xl" },
    field("Mode", mode, "allow: no prompt · confirm: Claude Code asks · approve: you approve each run · deny: never used"),
    h("label", { class: "flex items-start gap-2 text-sm" }, custody,
      h("span", {}, h("span", { class: "font-medium" }, "Custody"), h("span", { class: "block text-muted-foreground" }, "Commands get a dummy; keygent's proxy adds the real value only for approved hosts. Best for API tokens."))),
    h("div", { class: "flex justify-end" }, save));
}
function copyable(label, text) {
  const btn = h("button", { class: "btn btn-outline btn-sm shrink-0" }, icon("copy"), "Copy");
  btn.addEventListener("click", async () => { await navigator.clipboard.writeText(text); btn.lastChild.textContent = "Copied"; setTimeout(() => (btn.lastChild.textContent = "Copy"), 1500); });
  return h("div", { class: "space-y-1.5" }, h("p", { class: "text-sm font-medium" }, label),
    h("div", { class: "flex items-start gap-2 rounded-md bg-muted p-3" }, h("code", { class: "code flex-1" }, text), btn));
}
// Like Vault's "Paths" tab: how to refer to this secret. Only the handle is copied, never a value.
function detailUsage(s) {
  const host = s.hosts[0] || "<host>";
  return h("div", { class: "space-y-4 max-w-3xl" },
    h("p", { class: "text-sm text-muted-foreground" }, "Ask your agent in plain words, or paste one of these. Only the name is copied — never the value."),
    copyable("Placeholder", `{{keygent:${s.handle}}}`),
    s.custody
      ? copyable("Through the custody proxy", `keygent run -- 'TOKEN={{keygent:${s.handle}}} curl -H "Authorization: Bearer $TOKEN" "$KEYGENT_PROXY_URL/${host}/"'`)
      : copyable("As an environment variable (the tool reads it; never put it on the command line)", `keygent run -- '${s.env}={{keygent:${s.handle}}} your-tool'`),
    copyable("Ask Claude", `Use the ${s.handle} secret with keygent to …`));
}

// ── Projects ───────────────────────────────────────────────────────────────
function projects() {
  const add = h("button", { class: "btn btn-primary", onclick: () => addProject() }, icon("plus"), "Add project");
  const intro = "Folders whose .keygent.toml you trusted: their commands may use the secrets the file names, after approval.";
  if (!state.projects.length) return section("Projects", intro, h("div", { class: "flex justify-end" }, add), empty("No trusted projects."));
  return section("Projects", intro, h("div", { class: "flex justify-end" }, add),
    h("div", { class: "grid gap-4 md:grid-cols-2 2xl:grid-cols-3" }, ...state.projects.map((p) => h("div", { class: "card p-5 flex flex-col gap-4" },
      h("div", { class: "flex items-start gap-3" },
        h("div", { class: "size-10 shrink-0 rounded-lg bg-accent text-primary grid place-items-center" }, icon("projects", "size-5")),
        h("div", { class: "min-w-0 flex-1" }, h("p", { class: "font-mono text-sm font-medium break-all" }, p.path),
          h("p", { class: "text-xs text-muted-foreground mt-1" }, `trusted ${ago(p.trusted)} · ${exact(p.trusted)}`))),
      h("div", { class: "flex justify-end mt-auto" },
        h("button", { class: "btn btn-outline btn-sm", onclick: (e) => run(e.currentTarget, () => act("untrust", "", { path: p.path }), "Untrusted") }, icon("x"), "Untrust"))))));
}
function addProject() {
  const path = h("input", { class: "input font-mono", placeholder: "/Users/you/Projects/my-app", autocomplete: "off", spellcheck: "false" });
  dialog("Add project", "keygent reads the project's .keygent.toml and shows it to you before anything is trusted.",
    field("Project folder (full path)", path), "Continue", async () => {
      if (!path.value.startsWith("/")) throw new Error("Give the full path, starting with /");
      await act("trust", "", { path: path.value.trim() }, (begin) => reviewManifest(begin.trust));
      return "Project trusted";
    });
}
// Show exactly what will be trusted; resolves on "Trust", rejects on cancel.
function reviewManifest(t) {
  return new Promise((resolve, reject) => {
    const d = h("dialog", { class: "card w-[calc(100%-2rem)] max-w-2xl p-0 m-auto backdrop:bg-black/50 text-foreground" },
      h("div", { class: "p-6 space-y-4" },
        h("div", {}, h("h3", { class: "text-lg font-semibold" }, "Trust this manifest?"),
          h("p", { class: "mt-1 text-sm text-muted-foreground font-mono break-all" }, t.path)),
        h("pre", { class: "code max-h-80 overflow-auto rounded-md bg-muted p-4" }, t.manifest),
        h("p", { class: "text-xs text-muted-foreground font-mono" }, `sha256 ${t.sha256.slice(0, 16)}…`),
        h("div", { class: "flex justify-end gap-2" },
          h("button", { class: "btn btn-outline", onclick: () => { d.close(); reject(new Error("Cancelled")); } }, "Cancel"),
          h("button", { class: "btn btn-primary", onclick: () => { d.close(); resolve(); } }, icon("check"), "Trust"))));
    d.addEventListener("close", () => d.remove());
    document.body.append(d);
    d.showModal();
  });
}

// ── Activity (table) ───────────────────────────────────────────────────────
const EVENT_KIND = { run: "primary", approve: "success", deny: "danger", egress: "muted", exposed: "danger", add: "success", rm: "warning",
  rotate: "primary", trust: "success", untrust: "warning", console_login: "muted", auth_fail: "danger", console_auth_fail: "danger", reveal: "warning" };
const GROUPS = {
  all: () => true,
  runs: (a) => ["run", "grant", "egress", "capture"].includes(a.event),
  approvals: (a) => ["approve", "deny", "host_allow"].includes(a.event),
  changes: (a) => ["add", "rm", "rotate", "rename", "edit", "trust", "untrust", "passkey_add", "passkey_rm"].includes(a.event),
  access: (a) => /login|auth|unseal|seal|reveal|exposed/.test(a.event),
};
function details(a) {
  if (a.cmd) return a.cmd;
  if (a.host) return `${a.host}${a.requests ? ` · ${a.requests} request${a.requests === 1 ? "" : "s"}` : ""}`;
  return a.cwd || "";
}
function activityTable(items, compact) {
  if (!items.length) return h("p", { class: "p-5 text-sm text-muted-foreground" }, "No activity yet.");
  const th = (t, cls = "") => h("th", { class: `px-4 py-2.5 font-medium whitespace-nowrap ${cls}` }, t);
  return h("div", { class: "overflow-x-auto" }, h("table", { class: "w-full text-sm" },
    h("thead", { class: "bg-muted/50 text-left text-xs uppercase tracking-wide text-muted-foreground" },
      h("tr", {}, th("Time"), th("Event"), th("Secrets"), th("Details"), compact ? null : th("Via"), compact ? null : th("Result"))),
    h("tbody", { class: "divide-y" }, ...items.map((a) => h("tr", { class: "align-top hover:bg-muted/40" },
      h("td", { class: "px-4 py-2.5 whitespace-nowrap", title: exact(a.time) },
        h("div", { class: "tabular-nums" }, exact(a.time)), h("div", { class: "text-xs text-muted-foreground" }, ago(a.time))),
      h("td", { class: "px-4 py-2.5" }, badge(a.event.replace(/_/g, " "), EVENT_KIND[a.event] || "muted")),
      h("td", { class: "px-4 py-2.5 font-mono text-xs" }, (a.handles || []).join(", ") || h("span", { class: "text-muted-foreground" }, "—")),
      h("td", { class: "px-4 py-2.5 max-w-[32rem]" }, h("div", { class: "font-mono text-xs truncate", title: details(a) }, details(a) || "—")),
      compact ? null : h("td", { class: "px-4 py-2.5 text-xs text-muted-foreground whitespace-nowrap" }, a.channel || "—"),
      compact ? null : h("td", { class: "px-4 py-2.5 text-xs whitespace-nowrap" }, a.decision || (a.exit != null ? `exit ${a.exit}` : "—")))))));
}
function activity() {
  const group = h("select", { class: "input sm:w-44", "aria-label": "Show" },
    ...[["all", "All events"], ["runs", "Runs"], ["approvals", "Approvals"], ["changes", "Changes"], ["access", "Sign-ins & access"]]
      .map(([v, t]) => h("option", { value: v }, t)));
  const q = h("input", { class: "input pl-9", type: "search", placeholder: "Filter by secret, command or host", autocomplete: "off", spellcheck: "false" });
  const holder = h("div", { class: "card overflow-hidden" });
  const draw = () => {
    const f = q.value.trim().toLowerCase();
    holder.replaceChildren(activityTable(state.audit.filter(GROUPS[group.value])
      .filter((a) => !f || [a.event, details(a), ...(a.handles || [])].join(" ").toLowerCase().includes(f))));
  };
  group.addEventListener("change", draw);
  q.addEventListener("input", draw);
  draw();
  return section("Activity", "The broker's audit log (tamper-evident). Commands show placeholders, never values.",
    h("div", { class: "flex flex-col gap-3 sm:flex-row" }, group,
      h("div", { class: "relative flex-1 sm:max-w-md" }, h("span", { class: "absolute left-3 top-2.5 text-muted-foreground" }, icon("search")), q)),
    holder);
}

// ── Settings ───────────────────────────────────────────────────────────────
function settings() {
  const lock = h("select", { class: "input sm:max-w-xs" }, ...LOCK_CHOICES.map(([v, label]) => h("option", { value: v, selected: v === lockAfter() }, label)));
  const save = h("button", { class: "btn btn-primary" }, icon("check"), "Save");
  save.addEventListener("click", () => run(save, () => act("settings", "", { lockAfter: Number(lock.value) }), "Lock setting saved"));
  const keys = state.passkeys.length
    ? h("ul", { class: "divide-y" }, ...state.passkeys.map((p) => h("li", { class: "flex flex-wrap items-center gap-3 px-5 py-3" },
        h("div", { class: "size-9 rounded-lg bg-accent text-primary grid place-items-center" }, icon("secrets")),
        h("div", { class: "min-w-0 flex-1" }, h("p", { class: "text-sm font-medium" }, p.label),
          h("p", { class: "text-xs text-muted-foreground" }, `added ${exact(p.created)}`)))))
    : h("p", { class: "px-5 py-6 text-sm text-muted-foreground" }, "No passkeys.");
  return section("Settings", "Console security. Changes need your approval and are written to the audit log.",
    h("div", { class: "grid gap-4 xl:grid-cols-2 items-start" },
      panel("Console lock", null, h("div", { class: "p-5 space-y-4" },
        field("Lock when you leave this tab", lock,
          "Switching tabs, minimizing or clicking away starts the timer. Unlocking needs Touch ID (or `keygent ui --login`)."),
        h("div", { class: "flex justify-end" }, save))),
      panel("Passkeys", null, keys,
        h("p", { class: "px-5 py-3 border-t text-xs text-muted-foreground" }, "Add one from your terminal (needs your passphrase): ",
          h("code", { class: "font-mono text-foreground" }, "keygent passkey add"))),
      panel("This session", null, rowsList([
        ["Signed in with", method === "passphrase" ? "Passphrase (in the terminal); changes are confirmed by your computer's prompt" : "Passkey (Touch ID)"],
        ["Vault", h("span", { class: "text-success" }, "Unsealed")],
        ["Seals in", left(state.vault.secondsLeft)],
        ["Idle timeout", `${Math.round(state.vault.idleSeconds / 60)} minutes`],
        ["Console session", "15 minutes, metadata only"],
      ]))));
}

// ── Dialogs ────────────────────────────────────────────────────────────────
function dialog(title, desc, body, confirmLabel, onConfirm, danger) {
  const ok = h("button", { class: `btn ${danger ? "btn-danger" : "btn-primary"}` }, confirmLabel);
  const d = h("dialog", { class: "card w-[calc(100%-2rem)] max-w-md p-0 m-auto backdrop:bg-black/50 text-foreground" },
    h("form", { method: "dialog", class: "p-6 space-y-4" },
      h("div", {}, h("h3", { class: "text-lg font-semibold" }, title), desc ? h("p", { class: "mt-1 text-sm text-muted-foreground" }, desc) : null),
      body,
      h("div", { class: "flex justify-end gap-2 pt-2" }, h("button", { class: "btn btn-outline", value: "cancel" }, "Cancel"), ok)));
  ok.addEventListener("click", async (e) => {
    e.preventDefault();
    if (await run(ok, onConfirm)) d.close();
  });
  d.addEventListener("close", () => d.remove());
  document.body.append(d);
  d.showModal();
  return d;
}
function field(label, input, hint) {
  // label, control and hint each on their own line, whatever width the control has
  return h("label", { class: "flex flex-col items-start gap-1.5" }, h("span", { class: "text-sm font-medium" }, label), input,
    hint ? h("span", { class: "text-xs text-muted-foreground" }, hint) : null);
}

function addSecret() {
  const name = h("input", { class: "input font-mono", placeholder: "stripe/live", autocomplete: "off", spellcheck: "false" });
  const desc = h("input", { class: "input", placeholder: "Stripe live key", autocomplete: "off" });
  dialog("Add secret", "After your approval, a native window asks for the value. Check that it shows your session words.",
    h("div", { class: "space-y-3" }, field("Name", name, "lowercase, like service/env"), field("Description", desc, "helps the agent pick the right one")),
    "Continue", async () => {
      if (!HANDLE_RE.test(name.value)) throw new Error("Use lowercase letters, digits, . _ - and up to 3 slashes");
      await act("add", name.value, { description: desc.value.slice(0, 200) });
      return "Added";
    });
}
function rename(s) {
  const name = h("input", { class: "input font-mono", value: s.handle, autocomplete: "off", spellcheck: "false" });
  dialog(`Rename ${s.handle}`, "Commands and projects that use the old name will stop working.", field("New name", name), "Rename", async () => {
    if (!HANDLE_RE.test(name.value)) throw new Error("Not a valid name");
    await act("rename", s.handle, { to: name.value });
    location.hash = "#secrets";
    return "Renamed";
  });
}
function remove(s) {
  const confirm = h("input", { class: "input font-mono", placeholder: s.handle, autocomplete: "off", spellcheck: "false" });
  dialog(`Delete ${s.handle}?`, "The value is wiped from the vault. This can't be undone from here.",
    field("Type the name to confirm", confirm), "Delete", async () => {
      if (confirm.value !== s.handle) throw new Error("The name doesn't match");
      await act("rm", s.handle);
      location.hash = "#secrets";
      return "Deleted";
    }, true);
}
async function sealVault(btn) {
  await run(btn, async () => { await act("seal", ""); signOut("Vault sealed — run 'keygent unseal' to open it again"); return "Sealed"; });
}

// Run an action with button feedback; refresh afterwards. Returns true on success.
async function run(btn, fn, okMsg) {
  const label = [...btn.childNodes];
  btn.disabled = true;
  btn.replaceChildren(waitingLabel());
  try {
    const r = await fn();
    toast(typeof r === "string" ? r : r?.message || okMsg || "Done");
    if (token) await refresh();
    return true;
  } catch (e) {
    if (e.message !== "signed out" && e.message !== "Cancelled") toast(e.name === "NotAllowedError" ? "Cancelled" : e.message, "error");
    return false;
  } finally {
    btn.disabled = false;
    btn.replaceChildren(...label);
  }
}

// ── Wiring ─────────────────────────────────────────────────────────────────
$("signin-btn").addEventListener("click", signIn);
$("signin-icon").addEventListener("click", signIn);
$("pass-link").addEventListener("click", () => { $("pass-panel").classList.toggle("hidden"); });
$("pass-copy").addEventListener("click", async (e) => { await navigator.clipboard.writeText("keygent ui --login"); e.currentTarget.textContent = "Copied"; });
$("menu-btn").replaceChildren(icon("menu", "size-5"));
$("menu-btn").addEventListener("click", openMenu);
$("scrim").addEventListener("click", closeMenu);
$("seal-btn").prepend(icon("lock"));
$("seal-btn").addEventListener("click", (e) => sealVault(e.currentTarget));
$("status").prepend(icon("shield", "size-3.5"));
addEventListener("hashchange", render);
document.addEventListener("visibilitychange", () => (document.hidden ? away() : back()));
addEventListener("blur", away);
addEventListener("focus", back);
addEventListener("click", closeRowMenus);
addEventListener("keydown", (e) => { if (e.key === "Escape") { closeRowMenus(); closeMenu(); } });
// the TTL bar width comes from a data attribute (no inline style: strict CSP)
new MutationObserver(() => document.querySelectorAll(".ttl-bar[data-w]").forEach((b) => b.style.setProperty("width", `${b.dataset.w}%`)))
  .observe($("view"), { childList: true, subtree: true });
readLinks();
