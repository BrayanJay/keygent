// keygent console (SPEC §5.11, ADR 0005, ADR 0034). Plain JS, no dependencies.
// Security rules for this file:
// - page text is set only through textContent (never innerHTML), so broker data can't become markup;
// - the session token lives only in this module's memory and goes in a header, never a cookie or storage;
// - every state-changing action needs its own passkey assertion, which the broker checks;
// - secret values never pass through this page: add, rotate and view open native windows from the broker.

const HANDLE_RE = /^[a-z0-9][a-z0-9._-]{0,62}(\/[a-z0-9][a-z0-9._-]{0,62}){0,3}$/;
const HOST_RE = /^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const MODES = ["allow", "confirm", "approve", "deny"];

let token = null;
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
const badge = (text, kind = "muted") => h("span", { class: `badge badge-${kind}` }, text);
function toast(msg, kind = "success") {
  const t = h("div", { class: `card px-4 py-3 text-sm flex items-start gap-2 border-l-4 ${kind === "error" ? "border-l-destructive" : "border-l-success"}`, role: "status" },
    h("span", { class: "flex-1" }, msg));
  $("toasts").append(t);
  setTimeout(() => t.remove(), 4500);
}
// Times arrive as RFC 3339 strings (audit), Unix seconds (vault) or milliseconds (preview).
const ms = (t) => (typeof t === "string" ? Date.parse(t) : typeof t === "number" ? (t < 1e12 ? t * 1000 : t) : NaN);
const ago = (t) => {
  if (Number.isNaN(ms(t))) return "";
  const s = Math.max(0, Math.round((Date.now() - ms(t)) / 1000));
  return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`;
};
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

// Run a state-changing action: broker challenge → Touch ID → broker check.
async function act(action, handle, params = {}) {
  const begin = await call("/api/action/begin", { action, handle, params });
  const proof = await assertion(begin);
  return call("/api/action/finish", { id: begin.id, proof });
}

async function refresh() {
  state = await call("/api/state");
  const s = $("status-text");
  s.textContent = `Unsealed · ${left(state.vault.secondsLeft)} left`;
  render();
}

// ── Sign in / out ──────────────────────────────────────────────────────────
const scene = (s) => $("signin-icon").setAttribute("data-state", s);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
let restState = "idle"; // what the scene shows between attempts (idle or locked)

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
    const done = await call("/api/login/finish", { id: begin.id, proof });
    token = done.token;
    // accepted: let the auth line reach the vault before the console opens
    scene("ok");
    btn.textContent = "Unlocked";
    await sleep(reducedMotion() ? 200 : 1500);
    $("signin").classList.add("hidden");
    $("app").classList.remove("hidden");
    await refresh();
    scene(restState = "idle");
  } catch (e) {
    $("signin-msg").textContent = e.name === "NotAllowedError" ? "Cancelled — try again" : e.message;
    scene("err");
    setTimeout(() => scene(restState), 600);
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
}

// ── Passkey enrollment (link from `keygent passkey add`, one use, 5 min) ──
let enrollTicket = null;
function enrollMode() {
  const m = /^#enroll=([A-Za-z0-9_-]{22})$/.exec(location.hash);
  if (!m) return;
  enrollTicket = m[1];
  history.replaceState(null, "", "/"); // the ticket leaves the address bar and history right away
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
  overview: { title: "Overview", icon: "◎", render: overview },
  approvals: { title: "Approvals", icon: "✓", render: approvals },
  secrets: { title: "Secrets", icon: "⚿", render: secrets },
  projects: { title: "Projects", icon: "▣", render: projects },
  activity: { title: "Activity", icon: "≡", render: activity },
  settings: { title: "Settings", icon: "⚙", render: settings },
};
const LOCK_CHOICES = [[0, "Immediately"], [30, "After 30 seconds"], [60, "After 1 minute"], [300, "After 5 minutes"], [900, "After 15 minutes"]];
const lockLabel = (s) => (s === 0 ? "immediately" : s < 60 ? `after ${s}s` : `after ${s / 60}m away`);
// `#secret/<handle>[/<tab>]` is a detail page under Secrets; everything else is a top-level view.
function route() {
  const raw = decodeURIComponent(location.hash.slice(1));
  const m = /^secret\/(.+?)(?:@(overview|policy|usage|activity))?$/.exec(raw);
  if (m && state.handles.some((s) => s.handle === m[1])) return { name: "secrets", handle: m[1], tab: m[2] || "overview" };
  return { name: raw in VIEWS ? raw : "overview" };
}
const current = () => route().name;
const secretHref = (handle, tab) => `#secret/${encodeURIComponent(handle)}${tab && tab !== "overview" ? `@${tab}` : ""}`;

function render() {
  if (!state) return;
  closeRowMenus();
  const r = route();
  const name = r.name;
  $("title").textContent = r.handle || VIEWS[name].title;
  if (r.handle) {
    renderNav(name);
    $("view").replaceChildren(detail(r.handle, r.tab));
    return;
  }
  renderNav(name);
  $("view").replaceChildren(VIEWS[name].render());
}
function renderNav(name) {
  $("nav").replaceChildren(...Object.entries(VIEWS).map(([key, v]) => {
    const count = key === "approvals" ? state.pending.length : 0;
    return h("a", { class: "nav-link", href: `#${key}`, "aria-current": key === name ? "page" : null, onclick: closeMenu },
      h("span", { class: "w-4 text-center", "aria-hidden": "true" }, v.icon), v.title,
      count ? h("span", { class: "ml-auto badge badge-primary" }, count) : null);
  }));
}
function openMenu() { $("sidebar").classList.remove("-translate-x-full"); $("scrim").classList.remove("hidden"); }
function closeMenu() { $("sidebar").classList.add("-translate-x-full"); $("scrim").classList.add("hidden"); }

// ── Views ──────────────────────────────────────────────────────────────────
function section(title, desc, ...body) {
  return h("section", { class: "space-y-4" },
    h("div", {}, h("h2", { class: "text-2xl font-semibold tracking-tight" }, title),
      desc ? h("p", { class: "text-sm text-muted-foreground mt-1" }, desc) : null), ...body);
}
function stat(label, value, hint, kind) {
  return h("div", { class: "card p-5" },
    h("p", { class: "text-sm text-muted-foreground" }, label),
    h("p", { class: `mt-2 text-3xl font-semibold tracking-tight ${kind ? `text-${kind}` : ""}` }, value),
    hint ? h("p", { class: "mt-1 text-xs text-muted-foreground" }, hint) : null);
}
function empty(text) {
  return h("div", { class: "card p-10 text-center text-sm text-muted-foreground" }, text);
}

function panel(title, action, ...body) {
  return h("div", { class: "card flex flex-col min-w-0" },
    h("div", { class: "flex items-center gap-2 px-5 py-3.5 border-b" }, h("h3", { class: "font-medium" }, title),
      action ? h("div", { class: "ml-auto" }, action) : null),
    ...body);
}
function overview() {
  const exposed = state.handles.filter((x) => x.exposed);
  const custody = state.handles.filter((x) => x.custody);
  const waiting = state.pending.length
    ? h("ul", { class: "divide-y" }, ...state.pending.map((g) => h("li", { class: "flex flex-wrap items-center gap-3 px-5 py-3" },
        h("div", { class: "min-w-0 flex-1" },
          h("p", { class: "font-mono text-sm truncate" }, g.rendered.split("\n")[0]),
          h("p", { class: "text-xs text-muted-foreground truncate" }, [g.handles.join(", "), g.cwd, ago(g.created)].filter(Boolean).join(" · "))),
        g.unbound ? badge("unbound", "warning") : badge("bound", "success"),
        h("a", { class: "btn btn-primary btn-sm", href: "#approvals" }, "Review"))))
    : h("p", { class: "px-5 py-6 text-sm text-muted-foreground" }, "Nothing waiting. New requests show up here and in your terminal.");
  const attention = exposed.length
    ? h("ul", { class: "divide-y" }, ...exposed.map((s) => h("li", { class: "flex items-center gap-3 px-5 py-3" },
        h("span", { class: "dot bg-destructive" }),
        h("a", { href: secretHref(s.handle), class: "font-mono text-sm min-w-0 flex-1 truncate hover:text-primary" }, s.handle),
        h("button", { class: "btn btn-outline btn-sm", onclick: () => rotate(s) }, "Rotate"))))
    : h("p", { class: "px-5 py-6 text-sm text-success" }, "✓ No secret has leaked into a prompt or output.");
  const hosts = custody.length
    ? h("ul", { class: "divide-y" }, ...custody.map((s) => h("li", { class: "px-5 py-3 space-y-1.5" },
        h("a", { href: secretHref(s.handle), class: "font-mono text-sm hover:text-primary" }, s.handle),
        h("div", { class: "flex flex-wrap gap-1.5" }, ...(s.hosts.length ? s.hosts.map((x) => badge(x, "primary")) : [badge("no hosts yet", "muted")])))))
    : h("p", { class: "px-5 py-6 text-sm text-muted-foreground" }, "No secrets under custody.");
  return section("Overview", "Your vault at a glance.",
    h("div", { class: "grid gap-4 sm:grid-cols-2 xl:grid-cols-4" },
      stat("Secrets", state.handles.length, `${custody.length} under custody`),
      stat("Waiting for you", state.pending.length, "approval requests", state.pending.length ? "primary" : null),
      stat("Exposed", exposed.length, exposed.length ? "rotate these soon" : "nothing leaked", exposed.length ? "destructive" : "success"),
      stat("Session", left(state.vault.secondsLeft), `seals after ${Math.round(state.vault.idleSeconds / 60)}m idle · locks ${lockLabel(lockAfter())}`)),
    h("div", { class: "grid gap-4 xl:grid-cols-3 items-start" },
      h("div", { class: "grid gap-4 xl:col-span-2" },
        panel(`Waiting for you${state.pending.length ? ` (${state.pending.length})` : ""}`, h("a", { href: "#approvals", class: "text-sm text-primary hover:underline" }, "All approvals"), waiting),
        panel("Recent activity", h("a", { href: "#activity", class: "text-sm text-primary hover:underline" }, "View all"), activityList(state.audit.slice(0, 8)))),
      h("div", { class: "grid gap-4" },
        panel("Needs attention", null, attention),
        panel("Custody hosts", h("a", { href: "#secrets", class: "text-sm text-primary hover:underline" }, "Secrets"), hosts))));
}

function approvals() {
  if (!state.pending.length) return section("Approvals", "Commands agents asked to run with your secrets.", empty("Nothing waiting. Requests show up here and in your terminal."));
  return section("Approvals", "Read the whole command before approving. Approve unlocks once you've scrolled to the end.",
    h("div", { class: "grid gap-4 2xl:grid-cols-2 items-start" }, ...state.pending.map((g) => {
      const approve = h("button", { class: "btn btn-primary", disabled: true }, "Approve");
      const box = h("pre", { class: "code max-h-72 overflow-auto rounded-md bg-muted p-4", tabindex: "0" }, g.rendered);
      const unlock = () => { if (box.scrollTop + box.clientHeight >= box.scrollHeight - 4) approve.disabled = false; };
      box.addEventListener("scroll", unlock);
      requestAnimationFrame(unlock);
      approve.addEventListener("click", () => run(approve, () => act("approve", g.handles[0], { grant: g.id, key: g.key }), "Approved"));
      const deny = h("button", { class: "btn btn-outline", onclick: (e) => run(e.currentTarget, () => act("deny", g.handles[0], { grant: g.id }), "Denied") }, "Deny");
      return h("article", { class: "card overflow-hidden" },
        h("div", { class: "px-5 py-4 border-b flex flex-wrap items-center gap-2" },
          ...g.handles.map((x) => badge(x, "primary")),
          g.unbound ? badge("⚠ runs code keygent can't fully show", "warning") : badge("bound", "success"),
          h("span", { class: "ml-auto text-xs text-muted-foreground" }, [g.key.slice(0, 8), ago(g.created)].filter(Boolean).join(" · "))),
        h("div", { class: "p-5 space-y-3" },
          h("p", { class: "text-sm text-muted-foreground" }, "in ", h("span", { class: "font-mono text-foreground" }, g.cwd)),
          box,
          h("div", { class: "flex flex-wrap gap-2 justify-end" }, deny, approve)));
    })));
}

const modeKind = (m) => (m === "deny" ? "danger" : m === "allow" ? "success" : "muted");
function tags(s) {
  return h("div", { class: "flex flex-wrap gap-1.5" },
    badge(s.mode, modeKind(s.mode)),
    s.custody ? badge(`custody → ${s.hosts.length ? s.hosts.join(", ") : "no hosts yet"}`, "primary") : null,
    s.exposed ? badge("exposed", "danger") : null);
}

// Row "⋯" menu (one open at a time; closes on outside click, Escape or navigation).
function closeRowMenus() { document.querySelectorAll("[data-menu]").forEach((m) => m.classList.add("hidden")); }
function rowMenu(s) {
  const item = (label, fn, danger) => h("button", { role: "menuitem", class: `w-full text-left px-3 py-2 text-sm rounded-md hover:bg-muted ${danger ? "text-destructive" : ""}`,
    onclick: (e) => { e.stopPropagation(); closeRowMenus(); fn(e); } }, label);
  const menu = h("div", { "data-menu": "", role: "menu", class: "hidden absolute right-0 top-full mt-1 z-30 w-44 card p-1 shadow-lg" },
    item("View value", () => viewValue(s)),
    item("Rotate", () => rotate(s)),
    item("Policy", () => policy(s)),
    item("Rename", () => rename(s)),
    item("Delete", () => remove(s), true));
  const btn = h("button", { class: "btn btn-ghost btn-sm", "aria-label": `Actions for ${s.handle}`, "aria-haspopup": "menu",
    onclick: (e) => { e.preventDefault(); e.stopPropagation(); const open = menu.classList.contains("hidden"); closeRowMenus(); if (open) menu.classList.remove("hidden"); } }, "⋯");
  return h("div", { class: "relative" }, btn, menu);
}
const viewValue = (s) => run(document.activeElement, () => act("view", s.handle), "Shown in a native window");
const rotate = (s) => run(document.activeElement, () => act("rotate", s.handle), "Rotated");

function secrets() {
  const add = h("button", { class: "btn btn-primary", onclick: () => addSecret() }, "+ Add secret");
  if (!state.handles.length) return section("Secrets", null, h("div", { class: "flex justify-end" }, add), empty("No secrets yet."));
  const filter = h("input", { class: "input sm:max-w-xs", type: "search", placeholder: "Filter secrets", "aria-label": "Filter secrets", autocomplete: "off", spellcheck: "false" });
  const list = h("div", { class: "grid gap-4 2xl:grid-cols-2 items-start" });
  // Group by the first path segment, like folders: `digital-ocean/read` sits under `digital-ocean/`.
  const draw = () => {
    const q = filter.value.trim().toLowerCase();
    const shown = state.handles.filter((s) => !q || s.handle.includes(q) || s.description.toLowerCase().includes(q));
    const groups = new Map();
    for (const s of shown) {
      const i = s.handle.indexOf("/");
      const g = i < 0 ? "" : s.handle.slice(0, i + 1);
      groups.set(g, [...(groups.get(g) || []), s]);
    }
    list.replaceChildren(...(shown.length ? [...groups].map(([g, items]) => h("div", { class: "card" },
      h("div", { class: "flex items-center gap-2 px-4 py-2.5 border-b bg-muted/50 rounded-t-lg" },
        h("span", { class: "text-muted-foreground", "aria-hidden": "true" }, "▸"),
        h("span", { class: "font-mono text-sm font-medium" }, g || "(top level)"),
        h("span", { class: "ml-auto text-xs text-muted-foreground" }, `${items.length} secret${items.length === 1 ? "" : "s"}`)),
      ...items.map((s) => h("div", { class: "flex items-center gap-3 px-4 py-3 border-b last:border-b-0 hover:bg-muted/40" },
        h("a", { href: secretHref(s.handle), class: "min-w-0 flex-1 space-y-1.5" },
          h("div", { class: "flex flex-wrap items-baseline gap-x-3 gap-y-1" },
            h("span", { class: "font-mono text-sm font-medium text-primary" }, g ? s.handle.slice(g.length) : s.handle),
            h("span", { class: "font-mono text-xs text-muted-foreground" }, `$${s.env}`)),
          s.description ? h("p", { class: "text-sm text-muted-foreground truncate" }, s.description) : null,
          tags(s)),
        rowMenu(s))))) : [empty(`No secret matches “${filter.value}”.`)]));
  };
  filter.addEventListener("input", draw);
  draw();
  return section("Secrets", "Names and settings only. Values stay in the broker.",
    h("div", { class: "flex flex-col-reverse gap-3 sm:flex-row sm:items-center sm:justify-between" }, filter, add), list);
}

// Detail page with tabs (Overview · Policy · Usage · Activity).
function detail(handle, tab) {
  const s = state.handles.find((x) => x.handle === handle);
  const parts = handle.split("/");
  const crumbs = h("nav", { class: "flex flex-wrap items-center gap-1.5 text-sm text-muted-foreground", "aria-label": "Breadcrumb" },
    h("a", { href: "#secrets", class: "hover:text-foreground" }, "Secrets"),
    ...parts.flatMap((p, i) => [h("span", { "aria-hidden": "true" }, "/"),
      h("span", { class: i === parts.length - 1 ? "font-mono text-foreground" : "font-mono" }, p)]));
  const head = h("div", { class: "flex flex-col gap-4 sm:flex-row sm:items-start" },
    h("div", { class: "min-w-0 flex-1 space-y-2" },
      h("h2", { class: "font-mono text-2xl font-semibold tracking-tight break-all" }, handle),
      s.description ? h("p", { class: "text-sm text-muted-foreground" }, s.description) : null, tags(s)),
    h("div", { class: "flex flex-wrap gap-2" },
      h("button", { class: "btn btn-primary", onclick: () => viewValue(s) }, "View value"),
      h("button", { class: "btn btn-outline", onclick: () => rotate(s) }, "Rotate"),
      rowMenu(s)));
  const TABS = { overview: "Overview", policy: "Policy", usage: "Usage", activity: "Activity" };
  const tabs = h("div", { class: "flex gap-1 border-b overflow-x-auto", role: "tablist" },
    ...Object.entries(TABS).map(([k, label]) => h("a", { href: secretHref(handle, k), role: "tab", "aria-selected": k === tab ? "true" : "false",
      class: `px-3 py-2 text-sm font-medium border-b-2 -mb-px whitespace-nowrap ${k === tab ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}` }, label)));
  const body = { overview: () => detailOverview(s), policy: () => detailPolicy(s), usage: () => detailUsage(s),
                 activity: () => h("div", { class: "card" }, activityList(state.audit.filter((a) => a.handles?.includes(handle)))) }[tab]();
  return h("section", { class: "space-y-6" }, crumbs, head, tabs, body);
}
function rowsList(pairs) {
  return h("dl", { class: "card divide-y" }, ...pairs.map(([k, v]) => h("div", { class: "grid gap-1 px-5 py-3 sm:grid-cols-[12rem_1fr]" },
    h("dt", { class: "text-sm text-muted-foreground" }, k), h("dd", { class: "text-sm min-w-0 break-words" }, v))));
}
// Two columns on wide screens: details on the left; how to use it and its latest activity on the right.
function detailOverview(s) {
  const recent = state.audit.filter((a) => a.handles?.includes(s.handle)).slice(0, 5);
  return h("div", { class: "grid gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)] items-start" },
    h("div", { class: "space-y-4 min-w-0" },
      s.exposed ? h("div", { class: "card p-4 border-destructive/40 bg-destructive/10 text-sm" },
        h("p", { class: "font-medium text-destructive" }, "This value was seen outside keygent"),
        h("p", { class: "mt-1 text-muted-foreground" }, "It showed up in a prompt or tool output (redacted before the agent saw it). Rotate it to be safe.")) : null,
      rowsList([
        ["Environment variable", h("code", { class: "font-mono" }, s.env)],
        ["Mode", badge(s.mode, modeKind(s.mode))],
        ["Custody", s.custody ? "On — commands get a dummy; the real value only goes to approved hosts" : "Off — approved commands get the real value"],
        ["Approved hosts", s.hosts.length ? h("div", { class: "flex flex-wrap gap-1.5" }, ...s.hosts.map((x) => badge(x, "primary"))) : "None"],
        ["Value", "Never shown in this page. Use “View value” for a native window."],
      ])),
    h("div", { class: "space-y-4 min-w-0" },
      panel("Use it", h("a", { href: secretHref(s.handle, "usage"), class: "text-sm text-primary hover:underline" }, "More"),
        h("div", { class: "p-4" }, copyable("Placeholder", `{{keygent:${s.handle}}}`))),
      panel("Recent activity", h("a", { href: secretHref(s.handle, "activity"), class: "text-sm text-primary hover:underline" }, "All"), activityList(recent))));
}
function detailPolicy(s) {
  const mode = h("select", { class: "input sm:max-w-xs" }, ...MODES.map((m) => h("option", { value: m, selected: m === s.mode }, m)));
  const custody = h("input", { type: "checkbox", class: "size-4 accent-[var(--primary)]", checked: s.custody });
  const hosts = h("input", { class: "input font-mono", value: s.hosts.join(", "), placeholder: "api.example.com", autocomplete: "off", spellcheck: "false" });
  const save = h("button", { class: "btn btn-primary" }, "Save with Touch ID");
  save.addEventListener("click", () => run(save, async () => {
    const list = hosts.value.split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
    if (list.some((x) => !HOST_RE.test(x))) throw new Error("A host name isn't valid");
    await act("policy", s.handle, { mode: mode.value, custody: custody.checked, hosts: list });
    return "Policy saved";
  }));
  return h("div", { class: "card p-5 space-y-5 max-w-2xl" },
    field("Mode", mode, "allow: no prompt · confirm: Claude Code asks · approve: you approve each run · deny: never used"),
    h("label", { class: "flex items-start gap-2 text-sm" }, custody,
      h("span", {}, h("span", { class: "font-medium" }, "Custody"), h("span", { class: "block text-muted-foreground" }, "Commands get a dummy; keygent's proxy adds the real value only for approved hosts. Best for API tokens."))),
    field("Approved hosts", hosts, "comma-separated, e.g. api.digitalocean.com"),
    h("div", { class: "flex justify-end" }, save));
}
function copyable(label, text) {
  const btn = h("button", { class: "btn btn-outline btn-sm shrink-0" }, "Copy");
  btn.addEventListener("click", async () => { await navigator.clipboard.writeText(text); btn.textContent = "Copied ✓"; setTimeout(() => (btn.textContent = "Copy"), 1500); });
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

function projects() {
  if (!state.projects.length) return section("Projects", "Folders whose .keygent.toml you trusted.", empty("No trusted projects."));
  return section("Projects", "Folders whose .keygent.toml you trusted.",
    h("div", { class: "grid gap-4 md:grid-cols-2 2xl:grid-cols-3" }, ...state.projects.map((p) => h("div", { class: "card p-5 flex flex-col gap-4" },
      h("div", { class: "flex items-start gap-3" },
        h("div", { class: "size-9 shrink-0 rounded-md bg-accent text-primary grid place-items-center", "aria-hidden": "true" }, "▣"),
        h("div", { class: "min-w-0 flex-1" }, h("p", { class: "font-mono text-sm font-medium truncate" }, p.path),
          h("p", { class: "text-xs text-muted-foreground" }, [p.secrets != null ? `${p.secrets} secret${p.secrets === 1 ? "" : "s"}` : null, `trusted ${ago(p.trusted)}`].filter(Boolean).join(" · ")))),
      h("div", { class: "flex justify-end mt-auto" },
        h("button", { class: "btn btn-outline btn-sm", onclick: (e) => run(e.currentTarget, () => act("untrust", "", { path: p.path }), "Untrusted") }, "Untrust"))))));
}

function settings() {
  const lock = h("select", { class: "input sm:max-w-xs" }, ...LOCK_CHOICES.map(([v, label]) => h("option", { value: v, selected: v === lockAfter() }, label)));
  const save = h("button", { class: "btn btn-primary" }, "Save with Touch ID");
  save.addEventListener("click", () => run(save, async () => {
    await act("settings", "", { lockAfter: Number(lock.value) });
    return "Lock setting saved";
  }));
  const keys = state.passkeys.length
    ? h("ul", { class: "divide-y" }, ...state.passkeys.map((p) => h("li", { class: "flex flex-wrap items-center gap-3 px-5 py-3" },
        h("span", { class: "text-lg", "aria-hidden": "true" }, "⌘"),
        h("div", { class: "min-w-0 flex-1" }, h("p", { class: "text-sm font-medium" }, p.label),
          h("p", { class: "text-xs text-muted-foreground" }, [`added ${ago(p.created)}`, p.lastUsed ? `last used ${ago(p.lastUsed)}` : null].filter(Boolean).join(" · "))),
        p.current ? badge("this browser", "success") : null)))
    : h("p", { class: "px-5 py-6 text-sm text-muted-foreground" }, "No passkeys.");
  return section("Settings", "Console security. Changes need Touch ID and are written to the audit log.",
    h("div", { class: "grid gap-4 xl:grid-cols-2 items-start" },
      panel("Console lock", null, h("div", { class: "p-5 space-y-4" },
        field("Lock when you leave this tab", lock,
          "Switching tabs, minimizing or clicking away starts the timer. Unlocking needs Touch ID; your passphrase is never typed in the browser."),
        h("div", { class: "flex justify-end" }, save))),
      panel("Passkeys", null, keys,
        h("p", { class: "px-5 py-3 border-t text-xs text-muted-foreground" }, "Add one from your terminal (needs your passphrase): ",
          h("code", { class: "font-mono text-foreground" }, "keygent passkey add"))),
      panel("Session", null, rowsList([
        ["Vault", h("span", { class: "text-success" }, "Unsealed")],
        ["Seals in", left(state.vault.secondsLeft)],
        ["Idle timeout", `${Math.round(state.vault.idleSeconds / 60)} minutes`],
        ["Console session", "15 minutes, metadata only"],
      ]))));
}

function activity() {
  return section("Activity", "The broker's audit log (tamper-evident). Commands show placeholders, never values.",
    h("div", { class: "card" }, activityList(state.audit)));
}
function activityList(items) {
  if (!items.length) return h("p", { class: "p-5 text-sm text-muted-foreground" }, "No activity yet.");
  const kind = { run: "primary", approve: "success", deny: "danger", egress: "muted", exposed: "danger", add: "success", rm: "warning" };
  return h("ul", { class: "divide-y" }, ...items.map((a) => h("li", { class: "flex items-start gap-3 px-5 py-3" },
    badge(a.event, kind[a.event] || "muted"),
    h("div", { class: "min-w-0 flex-1" }, h("p", { class: "text-sm truncate" }, a.summary),
      a.handles?.length ? h("p", { class: "font-mono text-xs text-muted-foreground truncate" }, a.handles.join(" ")) : null),
    h("span", { class: "text-xs text-muted-foreground whitespace-nowrap" }, ago(a.time)))));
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
  dialog("Add secret", "After Touch ID, a native window asks for the value. Check that it shows your session words.",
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
    return "Renamed";
  });
}
function remove(s) {
  const confirm = h("input", { class: "input font-mono", placeholder: s.handle, autocomplete: "off", spellcheck: "false" });
  dialog(`Delete ${s.handle}?`, "The value is wiped from the vault. This can't be undone from here.",
    field("Type the name to confirm", confirm), "Delete", async () => {
      if (confirm.value !== s.handle) throw new Error("The name doesn't match");
      await act("rm", s.handle);
      return "Deleted";
    }, true);
}
function policy(s) {
  const mode = h("select", { class: "input" }, ...MODES.map((m) => h("option", { value: m, selected: m === s.mode }, m)));
  const hosts = h("input", { class: "input font-mono", value: s.hosts.join(", "), placeholder: "api.example.com", autocomplete: "off", spellcheck: "false" });
  const custody = h("input", { type: "checkbox", class: "size-4 accent-[var(--primary)]", checked: s.custody });
  dialog(`Policy for ${s.handle}`, "Changes need Touch ID and are written to the audit log.",
    h("div", { class: "space-y-3" },
      field("Mode", mode, "allow: no prompt · approve: every run asks · deny: never used"),
      h("label", { class: "flex items-center gap-2 text-sm" }, custody, "Custody (commands get a dummy; the real value only goes to approved hosts)"),
      field("Approved hosts", hosts, "comma-separated")),
    "Save", async () => {
      const list = hosts.value.split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
      if (list.some((x) => !HOST_RE.test(x))) throw new Error("A host name isn't valid");
      await act("policy", s.handle, { mode: mode.value, custody: custody.checked, hosts: list });
      return "Saved";
    });
}

// Run an action with button feedback; refresh afterwards. Returns true on success.
async function run(btn, fn, okMsg) {
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = "Waiting for Touch ID…";
  try {
    const r = await fn();
    toast(typeof r === "string" ? r : okMsg || "Done");
    if (token) await refresh();
    return true;
  } catch (e) {
    if (e.message !== "signed out") toast(e.name === "NotAllowedError" ? "Cancelled" : e.message, "error");
    return false;
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
}

// ── Wiring ─────────────────────────────────────────────────────────────────
$("signin-btn").addEventListener("click", signIn);
$("signin-icon").addEventListener("click", signIn);
$("menu-btn").addEventListener("click", openMenu);
$("scrim").addEventListener("click", closeMenu);
$("seal-btn").addEventListener("click", (e) => run(e.currentTarget, async () => { await act("seal", ""); signOut("Vault sealed"); return "Sealed"; }));
addEventListener("hashchange", render);
enrollMode();
document.addEventListener("visibilitychange", () => (document.hidden ? away() : back()));
addEventListener("blur", away);
addEventListener("focus", back);
addEventListener("click", closeRowMenus);
addEventListener("keydown", (e) => { if (e.key === "Escape") { closeRowMenus(); closeMenu(); } });
