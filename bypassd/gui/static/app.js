/* Bypass desktop app: the window. All state comes from the local backend (/api/state);
   nothing here decides how apps connect. User data is always inserted as text, never HTML. */
"use strict";

// ------------------------------------------------------------------ backend link
let TOKEN = (() => {
  const m = location.hash.match(/k=([\w-]+)/);
  if (m) {
    try { sessionStorage.setItem("bypass-token", m[1]); } catch (e) { /* private mode */ }
    history.replaceState(null, "", location.pathname);
    return m[1];
  }
  try { return sessionStorage.getItem("bypass-token") || ""; } catch (e) { return ""; }
})();

// A window opened by Bypass carries a one-time code (#n=...), swapped once for the token.
async function hello() {
  const m = location.hash.match(/n=([\w-]+)/);
  if (!m) return;
  history.replaceState(null, "", location.pathname);
  try {
    const r = await fetch("/api/hello", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ nonce: m[1] }) });
    const d = await r.json();
    if (d.token) {
      TOKEN = d.token;
      try { sessionStorage.setItem("bypass-token", TOKEN); } catch (e) { /* private mode */ }
    }
  } catch (e) { /* shown as "Bypass has closed" by the first poll */ }
}

async function api(path, body) {
  const opts = { headers: { "X-Bypass-Token": TOKEN }, cache: "no-store" };
  if (body !== undefined) {
    opts.method = "POST";
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const r = await fetch("/api/" + path, opts);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || "Bypass didn't answer (" + r.status + ").");
  return data;
}

async function act(path, body) {
  try {
    const r = await api(path, body || {});
    if (r.error) toast(r.error, "error");
    poll();
    return r;
  } catch (e) {
    toast(e.message, "error");
    return { error: e.message };
  }
}

// ------------------------------------------------------------------ DOM helpers
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v === null || v === undefined) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "html") el.innerHTML = v;          // only ever our own constant icons
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(3)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const $ = (id) => document.getElementById(id);

const ICONS = {
  stop: '<svg viewBox="0 0 16 16"><rect x="3.5" y="3.5" width="9" height="9" rx="1.5" fill="currentColor"/></svg>',
  plus: '<svg viewBox="0 0 16 16"><path d="M8 3v10M3 8h10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>',
  dots: '<svg viewBox="0 0 16 16"><circle cx="3.5" cy="8" r="1.3" fill="currentColor"/><circle cx="8" cy="8" r="1.3" fill="currentColor"/><circle cx="12.5" cy="8" r="1.3" fill="currentColor"/></svg>',
  chev: '<svg viewBox="0 0 16 16"><path d="m4 6 4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  globe: '<svg viewBox="0 0 20 20"><circle cx="10" cy="10" r="7.5" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M2.5 10h15M10 2.5c2.2 2.3 2.2 12.7 0 15M10 2.5c-2.2 2.3-2.2 12.7 0 15" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>',
  check: '<svg viewBox="0 0 12 12"><path d="M2.5 6.2 5 8.5l4.5-5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  warn: '<svg viewBox="0 0 12 12"><path d="M6 2.8v3.8" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="6" cy="9" r="1" fill="currentColor"/></svg>',
  x: '<svg viewBox="0 0 12 12"><path d="m3.2 3.2 5.6 5.6m0-5.6L3.2 8.8" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>',
  info: '<svg viewBox="0 0 12 12"><circle cx="6" cy="3.3" r="1" fill="currentColor"/><path d="M6 5.5v3.6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>',
  shield: '<svg viewBox="0 0 20 20"><path d="M10 2 3.5 4.5v5c0 4 2.8 6.9 6.5 8.5 3.7-1.6 6.5-4.5 6.5-8.5v-5z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><path d="m7 10 2 2 4-4.2" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  alert: '<svg viewBox="0 0 20 20"><path d="M10 2.8 1.8 17h16.4z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><path d="M10 8v4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/><circle cx="10" cy="14.5" r="1" fill="currentColor"/></svg>',
  spark: '<svg viewBox="0 0 20 20"><path d="M10 2.5v4M10 13.5v4M2.5 10h4M13.5 10h4M4.7 4.7l2.8 2.8M12.5 12.5l2.8 2.8M4.7 15.3l2.8-2.8M12.5 7.5l2.8-2.8" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>',
  undo: '<svg viewBox="0 0 20 20"><path d="M7 5 3 9l4 4M3.5 9H12a5 5 0 0 1 0 10h-2" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>',
};
const icon = (name, cls) => h("span", { class: "ico " + (cls || ""), html: ICONS[name], "aria-hidden": "true" });

function stateIcon(state) {
  if (state === "busy") return h("span", { class: "state-ico busy" }, h("span", { class: "spinner" }));
  const name = { ok: "check", warn: "warn", error: "x", info: "info" }[state] || "info";
  return h("span", { class: "state-ico " + state, html: ICONS[name], "aria-label": state });
}

// A program's icon (from its .exe, on Windows) or a coloured letter.
function appIcon(t) {
  if (!t) return h("span", { class: "app-ico letter" }, "?");
  if (t.id === "everything" || t.app_id === "everything" || t.hold) return h("span", { class: "app-ico letter everything", html: ICONS.globe });
  const letter = h("span", { class: "app-ico letter " + (t.kind === "custom" ? "" : (t.id || t.app_id || "")) },
    (t.name || "?").trim().charAt(0).toUpperCase());
  if (!t.icon || ui.noIcon.has(t.icon)) return letter;
  const img = h("img", { src: t.icon, alt: "", width: 32, height: 32 });
  img.addEventListener("error", () => { ui.noIcon.add(t.icon); img.parentNode && img.parentNode.replaceWith(letter); });
  return h("span", { class: "app-ico" }, img);
}

function toast(text, kind) {
  const el = h("div", { class: "toast " + (kind || "") }, text);
  $("toasts").append(el);
  setTimeout(() => el.remove(), kind === "error" ? 7000 : 4000);
}

/* A dialog. buttons: [{label, value, primary, danger, left}]; resolves with the value (or
   null on Esc / backdrop). `read` collects form values when a button is pressed. */
let closeDialog = null;
function dialog({ title, body, buttons, read }) {
  if (closeDialog) closeDialog(null);       // one dialog at a time: the older one is cancelled
  return new Promise((resolve) => {
    const root = $("modal");
    const close = (v) => {
      if (closeDialog !== close) return;
      closeDialog = null;
      root.hidden = true; root.replaceChildren(); document.removeEventListener("keydown", onKey); resolve(v);
    };
    closeDialog = close;
    const onKey = (e) => { if (e.key === "Escape") close(null); };
    const btns = buttons.map((b) => h("button", {
      class: "btn" + (b.primary ? " primary" : "") + (b.danger ? " danger" : "") + (b.left ? " left" : ""),
      onclick: () => close(b.value === null ? null : (read ? { button: b.value, ...read() } : b.value)),
    }, b.label));
    root.replaceChildren(h("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": title },
      h("div", { class: "body" }, h("h2", {}, title), body),
      h("div", { class: "foot" }, btns)));
    root.onclick = (e) => { if (e.target === root) close(null); };
    root.hidden = false;
    document.addEventListener("keydown", onKey);
    const first = root.querySelector("input:not([type=checkbox])") || btns.find((b) => b.classList.contains("primary")) || btns[0];
    first.focus();
  });
}

const fmtTime = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

// ------------------------------------------------------------------ UI state
const ui = { view: "home", open: new Set(), lastSig: {}, starting: new Set(), fails: 0, noIcon: new Set(),
             setupStep: 0, navSeq: 0 };
let S = null;   // last state from the backend

// Re-render a region only when what it shows has changed (keeps focus and scroll).
function region(id, sigValue, render) {
  const sig = JSON.stringify(sigValue);
  if (ui.lastSig[id] === sig) return;
  ui.lastSig[id] = sig;
  $(id).replaceChildren(...[].concat(render()).filter(Boolean));
}
const rerender = () => { ui.lastSig = {}; ui.rows = {}; $("home-running").replaceChildren(); renderAll(); };

const isLive = (s) => s.phase !== "done";
// Finished sessions: a clean stop disappears after a few seconds; a problem stays until dismissed.
const shown = (s) => isLive(s) || s.state.level === "failed" || (Date.now() / 1000 - (s.ended || 0)) < 6;

// ------------------------------------------------------------------ starting apps
async function startApp(tile, more) {
  if (ui.starting.has(tile.id)) return;
  ui.starting.add(tile.id);
  renderApps();
  let body = { app_id: tile.id, args: more && more.args !== undefined ? more.args : undefined,
               use_system: !!(more && more.use_system) };
  try {
    for (let step = 0; step < 3; step++) {
      const r = await api("start", body);
      if (r.need_consent) {
        const v = await dialog({
          title: r.key === "@everything" ? "Turn on Bypass for all apps?" : r.name + " uses the Windows proxy setting",
          body: [h("p", {}, r.scope_text),
                 h("ul", {}, h("li", {}, "Only while it runs. Your own setting comes back exactly when you stop."),
                   h("li", {}, "Other apps that follow this setting also use Bypass meanwhile; sites that aren't blocked still connect normally."))],
          buttons: [{ label: "Cancel", value: null }, { label: r.key === "@everything" ? "Turn on" : "Open " + r.name, value: "ok", primary: true }],
        });
        if (!v) return;
        body = { ...body, consent: true, remember: true };
        continue;
      }
      if (r.need_restart) {
        const v = await dialog({
          title: r.name + " is already open",
          body: h("p", {}, r.text),
          buttons: [{ label: "Cancel", value: null }, { label: "Restart " + r.name, value: "ok", primary: true }],
        });
        if (!v) return;
        body = { ...body, consent: true, restart: true };
        continue;
      }
      if (r.error) toast(r.error, "error");
      if (r.launched) toast(r.note);
      if (r.session) ui.open.delete(r.session);
      return;
    }
  } catch (e) {
    toast(e.message, "error");
  } finally {
    ui.starting.delete(tile.id);
    poll();
  }
}

async function tileOptions(t) {
  const args = h("input", { class: "input", id: "opt-args", value: t.args || "", spellcheck: "false", autocomplete: "off",
    placeholder: t.id === "steam" ? "for example: -silent" : "" });
  const sys = h("input", { type: "checkbox" });
  const canSystem = S.platform === "windows" && t.scope !== "system";
  const v = await dialog({
    title: t.name,
    body: [h("div", { class: "scope " + (t.scope === "system" ? "system" : "app") }, icon(t.scope === "system" ? "alert" : "shield"), h("div", {}, t.scope_text)),
      t.path ? h("p", { class: "small mono", style: "margin-top:12px;word-break:break-all;color:var(--text-3)" }, t.path) : null,
      h("div", { class: "field" }, h("label", { for: "opt-args" }, "Extra options for " + t.name + " (optional)"), args),
      canSystem ? h("label", { class: "check" }, sys, h("span", {}, "Use the Windows proxy setting", h("br"),
        h("span", { class: "muted small" }, "For apps that stay offline the normal way. Other apps may use Bypass too while it runs."))) : null],
    buttons: [t.kind === "custom" ? { label: "Remove", value: "remove", danger: true, left: true } : null,
      { label: "Cancel", value: null }, { label: "Open " + t.name, value: "open", primary: true }].filter(Boolean),
    read: () => ({ args: args.value, use_system: sys.checked }),
  });
  if (!v) return;
  if (v.button === "remove") { act("remove-recent", { id: t.id }); return; }
  startApp(t, { args: v.args, use_system: v.use_system });
}

async function addApp() {
  ui.adding = true;
  renderApps();
  await act("browse");
}

async function confirmAdd(r) {
  const name = h("input", { class: "input", id: "add-name", value: r.name || "", spellcheck: "false" });
  const path = h("input", { class: "input mono", id: "add-path", value: r.path || "", spellcheck: "false", placeholder: "Full path of the program" });
  const args = h("input", { class: "input", id: "add-args", value: "", spellcheck: "false" });
  const v = await dialog({
    title: "Add an app",
    body: [h("p", {}, "It gets its own tile, so it opens through Bypass with one click."),
      h("div", { class: "field" }, h("label", { for: "add-name" }, "Name"), name),
      r.path ? null : h("div", { class: "field" }, h("label", { for: "add-path" }, "Program"), path),
      h("div", { class: "field" }, h("label", { for: "add-args" }, "Extra options (optional)"), args)],
    buttons: [{ label: "Cancel", value: null }, { label: "Add", value: "add" }, { label: "Add and open", value: "open", primary: true }],
    read: () => ({ name: name.value, path: r.path || path.value.trim(), args: args.value }),
  });
  if (!v) return;
  const res = await act("add-app", { name: v.name, path: v.path, args: v.args });
  if (res.known && v.button !== "open") toast("That app already has a tile.");
  if (res.id && v.button === "open") {
    await poll();
    const t = S.apps.find((a) => a.id === res.id);
    if (t) startApp(t);
  }
}

let lastBrowse = null;
function handleBrowse() {
  const j = S.jobs.browse;
  if (j.running || !j.finished || j.finished === lastBrowse) return;
  lastBrowse = j.finished;
  if (!ui.adding) return;
  ui.adding = false;
  ui.lastSig["home-apps"] = null;
  const r = j.result || {};
  if (j.error) { toast("The file dialog didn't open. Type the program's path instead.", "error"); confirmAdd({}); }
  else if (r.unavailable) confirmAdd({});
  else if (r.error) toast(r.error, "error");
  else if (r.path) confirmAdd(r);
}

// ------------------------------------------------------------------ Home
function renderAlert() {
  region("home-alert", [S.leftover_proxy], () => S.leftover_proxy ? h("div", { class: "alert" },
    icon("alert"),
    h("p", {}, h("b", {}, "Your Windows proxy setting wasn't put back. "), "An earlier session ended unexpectedly, so some apps may be offline."),
    h("button", { class: "btn primary", onclick: () => act("restore-proxy") }, "Restore")) : null);
}

const MODE_WORDS = {
  flag: "A browser setting for this app only", env: "Proxy settings for this app only",
  system: "The Windows proxy setting", namespace: "A private network for this app",
};

function hintAction(hint) {
  if (hint.action === "relay_on") return h("button", { class: "btn", onclick: () => relayFlow(true) }, hint.label);
  return null;
}

function sessionTile(s) {
  return S.apps.find((a) => a.id === s.app_id || (a.kind === "custom" && a.path === s.path)) ||
    { id: s.app_id, name: s.name, hold: s.hold, kind: "custom" };
}

function summaryText(s) {
  const c = s.counts || {};
  const total = (c.direct || 0) + (c.alternative || 0) + (c.relay || 0) + (c.tor || 0);
  const via = (c.alternative || 0) + (c.relay || 0) + (c.tor || 0);
  if (!total || !isLive(s)) return "";
  return `· ${total} connection${total === 1 ? "" : "s"}` + (via ? `, ${via} through a workaround` : "") +
    (s.failed ? `, ${s.failed} failed` : "");
}

function runDetails(s) {
  const c = s.counts || {};
  return h("div", { class: "more-panel" },
    h("dl", { class: "kv" },
      h("dt", {}, "Connected through"), h("dd", {}, MODE_WORDS[s.mode] || (s.hold ? MODE_WORDS.system : "-")),
      h("dt", {}, "Connections"), h("dd", {}, `direct ${c.direct || 0}, alternative ${c.alternative || 0}, relay ${c.relay || 0}, Tor ${c.tor || 0}, failed ${s.failed || 0}`),
      s.failed_hosts && s.failed_hosts.length ? [h("dt", {}, "Failed recently"), h("dd", {}, s.failed_hosts.join(", "))] : null,
      s.around && s.around.length ? [h("dt", {}, "Went around Bypass"), h("dd", {}, s.around.join(", "))] : null,
      s.port ? [h("dt", {}, "Local proxy"), h("dd", {}, "127.0.0.1:" + s.port)] : null,
      s.technical ? [h("dt", {}, "Message"), h("dd", { class: "mono" }, s.technical)] : null),
    s.log && s.log.length ? h("div", { class: "log" }, s.log.join("\n")) : null);
}

function toggleDetails(id) {
  ui.open.has(id) ? ui.open.delete(id) : ui.open.add(id);
  renderRunning();
}

function runRow(s) {
  const st = s.state;
  const done = !isLive(s);
  const stopping = st.level === "busy" && st.label === "Stopping";
  const open = ui.open.has(s.id);
  const buttons = [];
  if (!done) {
    buttons.push(h("button", { class: "btn", disabled: stopping, onclick: () => act("stop", { id: s.id }) },
      stopping ? h("span", { class: "spinner" }) : h("span", { class: "ico", html: ICONS.stop }), stopping ? "Stopping" : "Stop"));
  } else {
    if (s.problem && s.problem.action === "restart") {
      buttons.push(h("button", { class: "btn primary", onclick: () => startApp(sessionTile(s), {}) }, "Try again"));
    }
    buttons.push(h("button", { class: "btn subtle", onclick: () => act("dismiss", { id: s.id }) }, "Dismiss"));
  }
  buttons.push(h("button", { class: "icon-btn", "aria-label": open ? "Hide details" : "Show details", "aria-expanded": open ? "true" : "false",
    onclick: () => toggleDetails(s.id) }, h("span", { class: "ico chev" + (open ? " open" : ""), html: ICONS.chev })));
  return h("div", { class: "run", "data-id": s.id },
    h("div", { class: "run-head" },
      appIcon(sessionTile(s)),
      h("div", { class: "grow" },
        h("div", { class: "row", style: "gap:8px" }, h("span", { class: "title ellipsis" }, s.hold ? "All apps" : s.name),
          !done && s.scope === "system" ? h("span", { class: "tag system" }, "Windows proxy") : null),
        h("div", { class: "status lv-" + st.level }, h("span", { class: "dot" }), h("b", {}, st.label),
          h("span", { class: "muted summary" }, summaryText(s)))),
      buttons),
    st.level !== "connected" && st.level !== "alternative" ? h("p", { class: "detail" }, st.detail) : null,
    (s.hints || []).map((x) => h("div", { class: "hint" + (x.action ? "" : " warn") }, h("p", {}, x.text), hintAction(x))),
    open ? runDetails(s) : null);
}

/* Rows stay the same DOM nodes while only numbers change, so a button never moves or
   disappears under the pointer; a row is rebuilt only when its state changes. */
function renderRunning() {
  const list = S.sessions.filter(shown);
  const host = $("home-running");
  ui.rows = ui.rows || {};
  if (!list.length) { host.replaceChildren(); ui.rows = {}; return; }
  let card = host.querySelector(".card");
  if (!card) {
    card = h("div", { class: "card" });
    host.replaceChildren(h("div", { class: "head" }, h("h2", {}, "Running")), card);
  }
  const keep = new Set();
  list.forEach((s, i) => {
    const sig = JSON.stringify([s.phase, s.state.level, s.state.label, s.state.level === "connected" || s.state.level === "alternative" ? "" : s.state.detail,
      s.hints, s.problem && s.problem.action, ui.open.has(s.id), s.scope, s.name, S.apps.length]);
    let row = ui.rows[s.id];
    if (!row || row.sig !== sig) {
      const el = runRow(s);
      if (row) row.el.replaceWith(el);
      row = ui.rows[s.id] = { el, sig };
      const log = el.querySelector(".log");
      if (log) requestAnimationFrame(() => { log.scrollTop = log.scrollHeight; });
    } else {
      row.el.querySelector(".summary").textContent = summaryText(s);
      const panel = row.el.querySelector(".more-panel");
      if (panel) {
        const fresh = runDetails(s);
        if (fresh.textContent !== panel.textContent) {
          const log = panel.querySelector(".log");
          const atEnd = log && log.scrollTop + log.clientHeight >= log.scrollHeight - 4;
          panel.replaceWith(fresh);
          const nlog = fresh.querySelector(".log");
          if (nlog) nlog.scrollTop = atEnd || !log ? nlog.scrollHeight : log.scrollTop;
        }
      }
    }
    if (card.children[i] !== row.el) card.insertBefore(row.el, card.children[i] || null);
    keep.add(s.id);
  });
  for (const id of Object.keys(ui.rows)) {
    if (!keep.has(id)) { ui.rows[id].el.remove(); delete ui.rows[id]; }
  }
}

const SHORT = { connected: "Connected", alternative: "Connected", checking: "Checking", problem: "Problems",
  failed: "Failed", stopped: "Stopped" };

function tileView(t) {
  const s = t.session && S.sessions.find((x) => x.id === t.session);
  const busy = ui.starting.has(t.id);
  let sub;
  if (busy) sub = [h("span", { class: "spinner" }), "Opening"];
  else if (s) sub = [h("span", { class: "dot" }), SHORT[s.state.level] || s.state.label];
  else if (t.missing) sub = "Not found";
  else sub = t.scope === "system" ? "Windows proxy" : "Only this app";
  const subEl = h("span", { class: "sub" + (s ? " lv-" + s.state.level : "") }, sub);
  return h("div", { class: "tile" + (s ? " running" : "") + (busy ? " busy" : "") },
    h("button", { class: "tile-main", disabled: busy || t.missing, title: s ? t.name + " is running through Bypass" : "Open " + t.name + " through Bypass",
      onclick: () => { if (s) { ui.open.add(s.id); renderRunning(); window.scrollTo({ top: 0, behavior: "smooth" }); } else startApp(t); } },
      appIcon(t), h("span", { class: "grow" }, h("div", { class: "name ellipsis" }, t.name), subEl)),
    h("button", { class: "icon-btn tile-more", "aria-label": "Options for " + t.name, title: "Options", onclick: () => tileOptions(t), html: ICONS.dots }));
}

function renderApps() {
  region("home-apps", [S.apps.map((t) => [t.id, t.name, t.session, t.icon, t.missing]),
    S.sessions.filter(isLive).map((s) => [s.id, s.state.level, s.state.label]), [...ui.starting], !!ui.adding], () => [
    h("div", { class: "head" }, h("h2", {}, "Open an app through Bypass"), h("span", { class: "aside" }, "Click to open. Close it, or press Stop, when you're done.")),
    h("div", { class: "tiles" }, S.apps.map(tileView),
      h("div", { class: "tile add" },
        h("button", { class: "tile-main", disabled: !!ui.adding, onclick: addApp },
          h("span", { class: "app-ico add", html: ICONS.plus }),
          h("span", { class: "grow" }, h("div", { class: "name" }, ui.adding ? "Choosing..." : "Add an app"),
            h("span", { class: "sub" }, "Any program")))))]);
}

function renderAll_apps() {
  const a = S.all_apps || {};
  const live = a.session && S.sessions.find((s) => s.id === a.session);
  region("home-all", [a, live && live.state.level, ui.starting.has("everything")], () => !a.available ? null : [
    h("div", { class: "head" }, h("h2", {}, "Everything else")),
    h("div", { class: "card allapps" },
      appIcon({ id: "everything" }),
      h("div", { class: "grow" }, h("div", { style: "font-weight:600" }, "All apps"),
        h("div", { class: "desc" }, a.via && !live
          ? `On while ${a.via} runs: it uses the Windows proxy setting, which other apps follow too.`
          : "Turns on the Windows proxy setting, so every app that follows it uses Bypass: Ubisoft Connect, launchers, apps you start yourself.")),
      a.via && !live ? toggle(true, () => {}, { label: "All apps", disabled: true }) : toggle(!!live, async (on) => {
        if (on) await startApp({ id: "everything", name: "All apps" });
        else if (a.session) await act("stop", { id: a.session });
        ui.lastSig["home-all"] = null;      // show what the backend says, not the click
        renderAll_apps();
      }, { label: "All apps", disabled: ui.starting.has("everything") || (live && live.state.label === "Stopping") }))]);
}

// ------------------------------------------------------------------ Settings
function toggle(checked, onchange, opts = {}) {
  const input = h("input", { type: "checkbox", role: "switch", ...(checked ? { checked: true } : {}),
    ...(opts.disabled ? { disabled: true } : {}), "aria-label": opts.label || "", onchange: (e) => onchange(e.target.checked) });
  return h("label", { class: "switch" }, h("span", { class: "state" }, checked ? "On" : "Off"), input, h("span", { class: "track" }));
}

function setting(name, desc, control) {
  return h("div", { class: "setting" },
    h("div", { class: "text" }, h("div", { class: "name" }, name), desc ? h("div", { class: "desc" }, desc) : null), control);
}

function renderSettings() {
  const p = S.prefs;
  const relayJob = S.jobs.relay;
  region("view-settings", [p, S.tor_available, S.signin, S.steam_autostart, S.relay, relayJob.running, S.platform, S.version,
    S.store_apps, S.jobs.store.running], () => {
    const out = [];
    out.push(h("div", { class: "head" }, h("h2", {}, "General")));
    const general = [
      setting("Theme", null, h("div", { class: "segmented", role: "group", "aria-label": "Theme" },
        [["system", "System"], ["light", "Light"], ["dark", "Dark"]].map(([v, l]) =>
          h("button", { "aria-pressed": p.theme === v ? "true" : "false", onclick: () => { applyTheme(v); act("prefs", { theme: v }); } }, l)))),
      setting("Remember apps I open", "Programs you open with Add an app keep their tile either way.",
        toggle(p.remember_recent, (v) => act("prefs", { remember_recent: v }), { label: "Remember apps I open" }))];
    if (S.signin !== null) general.push(setting("Open Bypass when I sign in", "Nothing starts until you open an app.",
      toggle(S.signin, (v) => act("signin", { on: v }), { label: "Open Bypass when I sign in" })));
    if (S.steam_autostart !== null) general.push(setting("Start Steam through Bypass when I sign in",
      "Steam's own \"start with Windows\" entry is set aside meanwhile, and put back when you turn this off.",
      toggle(S.steam_autostart, (v) => act("steam-autostart", { on: v }), { label: "Start Steam through Bypass when I sign in" })));
    out.push(h("div", { class: "card" }, general));

    out.push(h("div", { class: "head" }, h("h2", {}, "Connection")));
    const conn = [
      setting("Tor as a last resort",
        S.tor_available ? "For the few sites nothing else reaches. Slower; off is recommended."
          : "For the few sites nothing else reaches. Needs Tor, which isn't installed.",
        S.tor_available ? toggle(p.tor, (v) => act("prefs", { tor: v }), { label: "Tor as a last resort" })
          : h("button", { class: "btn", onclick: () => act("open-link", { name: "tor" }) }, "Get Tor"))];
    if (S.platform === "windows") {
      const r = S.relay || { sites: [], status: "off" };
      const on = r.sites.length > 0 && r.status === "ok";
      conn.push(setting("Ubisoft fix",
        on ? "On. Windows trusts Bypass's certificate only for Ubisoft's connection server."
          : r.sites.length ? "Set up, but Windows doesn't trust the certificate yet."
            : "Turn on if Ubisoft Connect, or a game that uses it, can't connect.",
        relayJob.running ? h("span", { class: "row muted small" }, h("span", { class: "spinner" }), "Waiting for Windows")
          : h("button", { class: "btn", onclick: () => relayFlow(!on) }, on ? "Turn off" : r.sites.length ? "Set up again" : "Turn on")));
    }
    if (S.store_apps) {
      const st = S.store_apps.status, mine = S.store_apps.mine;
      const allowed = st === "allowed";
      const buttons = S.jobs.store.running ? [h("span", { class: "row muted small" }, h("span", { class: "spinner" }), "Waiting for Windows")]
        : [mine ? h("button", { class: "btn subtle", onclick: () => storeFlow(false) }, "Undo") : null,
           allowed ? null : h("button", { class: "btn", onclick: () => storeFlow(true) }, "Allow")].filter(Boolean);
      conn.push(setting("Microsoft Store apps with All apps",
        allowed ? "Allowed: Store apps (Store, Xbox, Mail, Netflix...) can use Bypass when All apps is on."
          : st === "partly" ? "Some Store apps are allowed; newer ones aren't yet. Allow them too, or undo what Bypass allowed."
            : "Windows keeps Store apps from reaching programs on this PC, so with All apps on they go offline. Allowing them needs administrator permission once.",
        buttons.length ? h("div", { class: "row", style: "gap:6px" }, buttons) : h("span", { class: "tag" }, "Allowed")));
    }
    conn.push(h("div", { class: "setting" }, h("details", { class: "more grow" }, h("summary", {}, "How Bypass connects"),
      h("div", { class: "inner methods" },
        [["Direct", "If a site isn't blocked, the app connects to it normally."],
         ["Alternative route", "If the network blocks a site by its name, Bypass sends the start of the connection so the filter can't read the name. The connection stays encrypted end to end."],
         ["Local relay", "Only for sites the network intercepts (the Ubisoft fix), and only with your permission."],
         ["Tor", "Optional, last resort."]]
          .map(([t, d], i) => h("div", { class: "method" }, h("span", { class: "num" }, i + 1), h("div", {}, h("b", {}, t), h("div", { class: "muted" }, d))))))));
    out.push(h("div", { class: "card" }, conn));

    out.push(h("div", { class: "head" }, h("h2", {}, "About")));
    out.push(h("div", { class: "card" }, setting("Bypass " + S.version,
      "Closing Bypass stops the apps it opened and puts every changed setting back.",
      h("button", { class: "btn", onclick: quitApp }, "Close Bypass"))));
    return out;
  });
}

async function storeFlow(allow) {
  if (!allow) { act("store-apps", { on: false }); return; }
  const ok = await dialog({
    title: "Let Microsoft Store apps use Bypass?",
    body: [h("p", {}, "Store apps (Microsoft Store, Xbox, Mail, Netflix and others) are isolated by Windows: they may not connect to programs on this PC. With All apps on, the Windows proxy setting points at Bypass on this PC, so they can't connect at all."),
      h("ul", {},
        h("li", {}, "Windows asks for administrator permission once."),
        h("li", {}, "Bypass lifts that isolation only for connections to this PC (Windows' own CheckNetIsolation tool). It doesn't change anything else."),
        h("li", {}, "Undo it any time here; uninstalling Bypass undoes it too."))],
    buttons: [{ label: "Cancel", value: null }, { label: "Continue", value: "ok", primary: true }],
  });
  if (ok) act("store-apps", { on: true });
}

async function relayFlow(turnOn) {
  if (!turnOn) {
    const ok = await dialog({ title: "Turn off the Ubisoft fix?",
      body: h("p", {}, "Bypass removes its certificate from Windows (Windows may ask you to confirm). Ubisoft Connect won't connect on this network afterwards."),
      buttons: [{ label: "Cancel", value: null }, { label: "Turn off", value: "ok", primary: true }] });
    if (ok) act("relay", { on: false });
    return;
  }
  const ok = await dialog({
    title: "Turn on the Ubisoft fix?",
    body: [h("p", {}, "This network intercepts Ubisoft Connect's secure connection, so Ubisoft refuses it. Bypass can relay that one connection on this PC:"),
      h("ul", {},
        h("li", {}, "Bypass creates a certificate on this PC. It never leaves this PC."),
        h("li", {}, "Windows asks whether to trust it: click Yes. It can only vouch for Ubisoft's connection server (dmx.upc.ubisoft.com), never other sites."),
        h("li", {}, "Bypass checks Ubisoft's real certificate itself, so the connection is still verified."),
        h("li", {}, "While it's on, Bypass can see Ubisoft Connect's traffic to that server, on this PC only."),
        h("li", {}, "Turn it off any time in Settings; that removes the certificate."))],
    buttons: [{ label: "Cancel", value: null }, { label: "Continue", value: "ok", primary: true }],
  });
  if (ok) act("relay", { on: true });
}

async function quitApp() {
  const running = S.sessions.filter(isLive);
  if (running.length) {
    const ok = await dialog({ title: "Close Bypass?",
      body: h("p", {}, "These will be closed too: " + running.map((s) => s.hold ? "All apps" : s.name).join(", ") + "."),
      buttons: [{ label: "Cancel", value: null }, { label: "Close all", value: "ok", primary: true }] });
    if (!ok) return;
  }
  ui.quitting = true;
  await act("quit", { stop_sessions: true });
  window.close();
}

// ------------------------------------------------------------------ Help
function checkList(list, quiet) {
  return h("ul", { class: "checks" }, list.map((c) => h("li", {}, stateIcon(c.state),
    h("div", { class: "grow" }, h("div", { class: "t" }, c.title), h("div", { class: "x" }, c.text),
      c.fix && !(quiet && c.state === "info") ? h("div", { class: "fix" }, h("button", { class: "btn", onclick: () => fixAction(c.fix) }, c.fix_label)) : null))));
}

function testList(t) {
  return h("ul", { class: "checks" }, t.sites.map((r) => h("li", {}, stateIcon(r.ok ? "ok" : "error"),
    h("div", { class: "grow" }, h("div", { class: "t" }, r.label), h("div", { class: "x" }, r.text)))));
}

function checkUp() {
  act("checks");
  act("test");
}

function renderHelp() {
  const j = S.jobs;
  const checks = j.checks.result || [];
  $("help-dot").hidden = !(S.leftover_proxy || checks.some((c) => c.state === "error"));
  region("view-help", [j.checks, j.test, j.report, S.leftover_proxy, S.activity, S.platform], () => {
    const out = [];
    const busy = j.checks.running || j.test.running;
    out.push(h("div", { class: "head" }, h("h2", {}, "Check this PC"),
      h("button", { class: "btn primary", disabled: busy, onclick: checkUp }, busy ? h("span", { class: "spinner" }) : null, busy ? "Checking" : "Check now")));
    const card = [];
    if (checks.length) card.push(checkList(checks));
    if (j.test.result) card.push(testList(j.test.result));
    if (j.checks.error || j.test.error) card.push(h("p", { class: "empty" }, "The check couldn't finish: " + (j.checks.error || j.test.error)));
    out.push(h("div", { class: "card" }, card.length ? card : h("p", { class: "empty" },
      busy ? "Checking..." : "Checks that Bypass is set up right, and connects to Steam, Roblox and an ordinary site the way an app would.")));

    out.push(h("div", { class: "head" }, h("h2", {}, "Fix and share")));
    const rows = [];
    if (S.platform === "windows") {
      rows.push(setting("Restore Windows proxy settings", S.leftover_proxy
        ? "An earlier session didn't put your setting back. Some apps may be offline until you do."
        : "Nothing to restore: Bypass hasn't left anything changed.",
        h("button", { class: S.leftover_proxy ? "btn primary" : "btn", disabled: !S.leftover_proxy, onclick: () => act("restore-proxy") }, "Restore")));
    }
    const rep = j.report.result;
    rows.push(setting("Diagnostic report",
      rep ? "Saved " + rep.name + " in " + rep.folder + "."
        : "A zip of Bypass's logs for whoever helps you. Your user name, account IDs, e-mail addresses, passwords and login tokens are removed. Bypass doesn't send it anywhere.",
      rep ? h("button", { class: "btn", onclick: () => act("reveal", { path: rep.path }) }, "Show in folder")
        : h("button", { class: "btn", disabled: j.report.running, onclick: () => act("report") },
          j.report.running ? h("span", { class: "spinner" }) : null, j.report.running ? "Creating" : "Create")));
    out.push(h("div", { class: "card" }, rows));

    const acts = S.activity.slice().reverse();
    out.push(h("div", { class: "head" }, h("h2", {}, "Activity")));
    out.push(h("div", { class: "card" }, acts.length
      ? h("ul", { class: "activity" }, acts.map((a) => h("li", {}, h("time", {}, fmtTime(a.t)), h("span", { class: a.level }, a.text))))
      : h("p", { class: "empty" }, "Apps you open and close appear here.")));
    return out;
  });
}

function fixAction(fix) {
  if (fix === "restore_proxy") act("restore-proxy").then(() => act("checks"));
  else if (fix === "link_tor") act("open-link", { name: "tor" });
  else if (fix === "relay_repair") relayFlow(true);
  else if (fix === "steam_autostart") act("steam-autostart", { on: true }).then(() => act("checks"));
}

// ------------------------------------------------------------------ first run
function renderSetup() {
  const el = $("setup");
  if (S.prefs.first_run_done || ui.setupDone) { el.hidden = true; return; }
  el.hidden = false;
  const j = S.jobs;
  const step = ui.setupStep;
  region("setup", [step, step ? [j.checks, j.test] : 0], () => {
    const finish = () => { ui.setupDone = true; act("prefs", { first_run_done: true }); renderAll(); };
    if (step === 0) {
      return h("div", { class: "setup-inner" },
        h("img", { src: "icon.svg", alt: "", width: 56, height: 56 }),
        h("h1", {}, "Welcome to Bypass"),
        h("p", { class: "lead" }, "Some networks block apps like Steam or Roblox. Bypass opens the apps you choose through a connection that works, without a VPN."),
        h("ul", { class: "points" },
          h("li", {}, icon("shield"), h("div", {}, h("b", {}, "Only the apps you open. "), h("span", { class: "muted" }, "Everything else is left alone, unless you turn on All apps."))),
          h("li", {}, icon("spark"), h("div", {}, h("b", {}, "Automatic. "), h("span", { class: "muted" }, "For each site Bypass finds a way that works; sites that aren't blocked connect normally."))),
          h("li", {}, icon("undo"), h("div", {}, h("b", {}, "Undone when you stop. "), h("span", { class: "muted" }, "Anything Bypass changes is put back when you press Stop or close Bypass.")))),
        h("div", { class: "actions" }, h("span"), h("button", { class: "btn primary big", onclick: () => { ui.setupStep = 1; checkUp(); renderAll(); } }, "Get started")));
    }
    const busy = j.checks.running || j.test.running || (!j.checks.result && !j.checks.error);
    const bad = (j.checks.result || []).filter((c) => c.state === "error").length +
      ((j.test.result && j.test.result.sites) || []).filter((r) => !r.ok).length;
    return h("div", { class: "setup-inner" },
      h("h1", {}, busy ? "Checking this PC" : bad ? "Almost ready" : "You're ready"),
      h("p", { class: "lead" }, busy ? "This takes a few seconds."
        : bad ? "Bypass works, but something below needs a look. You can fix it later in Help."
          : "Click an app to open it through Bypass. Press Stop, or close the app, when you're done."),
      h("div", { class: "card" }, j.checks.result ? checkList(j.checks.result, true) : h("p", { class: "empty" }, "Checking...")),
      j.test.result ? h("div", { class: "card" }, testList(j.test.result)) : null,
      h("div", { class: "actions" }, h("span"), h("button", { class: "btn primary big", disabled: busy && !j.checks.result, onclick: finish }, busy ? "Skip" : "Done")));
  });
}

// ------------------------------------------------------------------ frame
const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");
function applyTheme(t) {
  if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
  else document.documentElement.removeAttribute("data-theme");
  const dark = t === "dark" || (t !== "light" && darkQuery.matches);
  $("theme-color").setAttribute("content", dark ? "#1f1f1f" : "#f3f3f3");
}
darkQuery.addEventListener("change", () => S && applyTheme(S.prefs.theme));

function show(view) {
  ui.view = view;
  for (const b of document.querySelectorAll(".tab")) b.setAttribute("aria-current", b.dataset.view === view ? "page" : "false");
  for (const v of ["home", "settings", "help"]) $("view-" + v).hidden = v !== view;
  if (view === "help" && S && !S.jobs.checks.result && !S.jobs.checks.running) act("checks");
  window.scrollTo(0, 0);
}

function renderAll() {
  if (!S) return;
  applyTheme(S.prefs.theme);
  if (S.nav && S.nav.seq !== ui.navSeq) { ui.navSeq = S.nav.seq; show(S.nav.view); }
  renderSetup();
  renderAlert();
  renderRunning();
  renderApps();
  renderAll_apps();
  renderSettings();
  renderHelp();
}

async function poll() {
  try {
    S = await api("state");
    ui.fails = 0;
    $("offline").hidden = true;
    handleBrowse();
    renderAll();
  } catch (e) {
    if (++ui.fails >= 3 && !ui.quitting) $("offline").hidden = false;
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  for (const b of document.querySelectorAll(".tab")) b.addEventListener("click", () => show(b.dataset.view));
  await hello();
  poll();
  setInterval(poll, 1000);
});

// Tell the backend the page is going away (a closed window closes Bypass; a reload doesn't,
// because the reloaded page asks for news again at once).
window.addEventListener("pagehide", () => {
  try {
    fetch("/api/bye", { method: "POST", keepalive: true, body: "{}",
      headers: { "X-Bypass-Token": TOKEN, "Content-Type": "application/json" } });
  } catch (e) { /* closing anyway */ }
});

// Closing the window closes Bypass, which closes the apps it opened: say so first.
window.addEventListener("beforeunload", (e) => {
  if (!ui.quitting && S && S.windowed && S.sessions.some(isLive)) {
    e.preventDefault();
    e.returnValue = "";
  }
});
