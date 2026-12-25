/* Bypass desktop app: the window. Everything shown comes from the local backend (/api/state);
   nothing here decides how apps connect. User data is always inserted as text, never HTML. */
"use strict";

// ------------------------------------------------------------------ backend link
const store = {
  get() { try { return sessionStorage.getItem("bypass-token") || ""; } catch (e) { return ""; } },
  set(v) { try { sessionStorage.setItem("bypass-token", v); } catch (e) { /* private mode */ } },
};
let TOKEN = store.get();

// The window's address carries a one-time code (#n=...), swapped once for the token; tests and
// --no-window pass the token itself (#k=...).
async function hello() {
  const m = location.hash.match(/([nk])=([\w-]+)/);
  if (!m) return;
  history.replaceState(null, "", location.pathname);
  if (m[1] === "k") TOKEN = m[2];
  else {
    try {
      const r = await fetch("/api/hello", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ nonce: m[2] }) });
      TOKEN = (await r.json()).token || TOKEN;
    } catch (e) { return; }              // the first poll then shows that Bypass is gone
  }
  store.set(TOKEN);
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
  if (!r.ok) throw new Error(data.error || "Bypass didn't answer.");
  return data;
}

async function act(path, body) {
  try {
    const r = await api(path, body || {});
    if (r.error) toast(r.error);
    if (polling) await polling;            // it may have been asked before this change
    await poll();
    return r;
  } catch (e) {
    toast(e.message);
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
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(4)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : String(kid));
  }
  return el;
}
const $ = (id) => document.getElementById(id);

const PATHS = {
  power: '<path d="M8 1.8v6"/><path d="M4.4 4a5.6 5.6 0 1 0 7.2 0"/>',
  gear: '<path d="M2 4.5h7M12.5 4.5H14M2 11.5h1.5M7 11.5h7"/><circle cx="10.7" cy="4.5" r="1.8"/><circle cx="5.2" cy="11.5" r="1.8"/>',
  back: '<path d="M13 8H3.5M7.5 4l-4 4 4 4"/>',
  x: '<path d="m4 4 8 8m0-8-8 8"/>',
  plus: '<path d="M8 3v10M3 8h10"/>',
  dots: '<path d="M3.5 8h.01M8 8h.01M12.5 8h.01"/>',
  globe: '<circle cx="8" cy="8" r="6"/><path d="M2 8h12M8 2c2.2 2.4 2.2 9.6 0 12M8 2C5.800 4.400 5.800 11.600 8 14"/>',
  check: '<path d="m3.5 8.300 3 3 6-6.500"/>',
  bang: '<path d="M8 3.500v5M8 12h.01"/>',
  info: '<path d="M8 7.500v5M8 4h.01"/>',
};
function icon(name) {
  const t = document.createElement("template");
  t.innerHTML = `<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="${name === "dots" ? 2.4 : 1.6}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${PATHS[name]}</svg>`;
  return t.content.firstChild;
}
const iconButton = (name, label, onclick, attrs) => h("button", { class: "icon", "aria-label": label, title: label, onclick, ...attrs }, icon(name));
const mark = (state) => h("span", { class: "mark " + state },
  state === "busy" ? h("span", { class: "spin" }) : icon({ ok: "check", bad: "x", error: "x", warn: "bang" }[state] || "info"));

// A program's own icon (Windows), or the first letter of its name.
function appIcon(t) {
  const letter = () => h("span", { class: "tile-ico" }, (t.name || "?").trim().charAt(0).toUpperCase());
  if (!t.icon || ui.noIcon.has(t.icon)) return letter();
  const img = h("img", { src: t.icon, alt: "" });
  const box = h("span", { class: "tile-ico bare" }, img);
  img.addEventListener("error", () => { ui.noIcon.add(t.icon); box.replaceWith(letter()); });
  return box;
}

function toast(text) {
  const el = h("div", { class: "toast" }, text);
  $("toasts").append(el);
  setTimeout(() => el.remove(), Math.max(4000, text.length * 70));
}

function toggle(on, label, onchange, disabled) {
  return h("button", { class: "toggle", role: "switch", "aria-checked": String(!!on), "aria-label": label, disabled,
    onclick: (e) => { e.currentTarget.setAttribute("aria-checked", String(!on)); onchange(!on); } });
}

let closeDialog = null;
/* One dialog at a time. buttons: [{label, value, primary, first}]. Resolves with the pressed value
   (with `read`, an object of the form's values too), or null when cancelled. */
function dialog({ title, body, buttons, read }) {
  if (closeDialog) closeDialog(null);
  return new Promise((resolve) => {
    const root = $("modal"), before = document.activeElement;
    const close = (v) => {
      if (closeDialog !== close) return;
      closeDialog = null;
      root.hidden = true;
      root.replaceChildren();
      document.removeEventListener("keydown", onKey);
      if (before && before.isConnected) before.focus();
      resolve(v);
    };
    closeDialog = close;
    const box = h("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": title },
      h("div", { class: "body" }, h("h2", {}, title), body),
      h("div", { class: "foot" }, buttons.map((b) => h("button", {
        class: "btn" + (b.primary ? " primary" : "") + (b.first ? " first" : ""),
        onclick: () => close(b.value === null ? null : read ? { button: b.value, ...read() } : b.value) }, b.label))));
    const onKey = (e) => {
      if (e.key === "Escape") close(null);
      if (e.key === "Enter" && e.target.tagName === "INPUT") { e.preventDefault(); box.querySelector(".primary").click(); }
      if (e.key === "Tab") {                               // keep the focus inside the dialog
        const all = [...box.querySelectorAll("button, input")];
        const edge = e.shiftKey ? all[0] : all[all.length - 1];
        if (document.activeElement === edge) { e.preventDefault(); (e.shiftKey ? all[all.length - 1] : all[0]).focus(); }
      }
    };
    root.onclick = (e) => { if (e.target === root) close(null); };
    root.replaceChildren(box);
    root.hidden = false;
    document.addEventListener("keydown", onKey);
    (box.querySelector("input") || box.querySelector(".primary") || box.querySelector("button")).focus();
  });
}
const CANCEL = { label: "Cancel", value: null };

// ------------------------------------------------------------------ state
const ui = { view: "home", sig: {}, noIcon: new Set(), open: new Set(), starting: new Set(), rows: {}, fails: 0,
  nav: 0, addSite: false, diagSite: "", logFilter: "", logSession: null, browsing: null };
let S = null;

const live = (s) => s.phase !== "done";
const shown = (s) => live(s) || s.state.level === "failed" || Date.now() / 1000 - (s.ended || 0) < 6;
// Without the switch (Linux) there is only the developer view.
const dev = () => S.prefs.developer || !S.power.available;

// Redraw a region only when what it shows changed: focus, scroll and hover survive the polling.
function region(id, sigValue, render) {
  const sig = JSON.stringify(sigValue);
  if (ui.sig[id] === sig) return;
  ui.sig[id] = sig;
  $(id).replaceChildren(...[].concat(render()).flat(3).filter(Boolean));
}

// ------------------------------------------------------------------ header
const TABS = [["home", "Home"], ["apps", "Apps"], ["logs", "Logs"], ["diagnose", "Diagnose"]];
function renderTop() {
  document.documentElement.classList.toggle("dev", dev());
  region("top", [dev(), ui.view, S.power.available], () => {
    const back = !dev() && ui.view !== "home";
    return [
      back ? h("div", { class: "brand" }, iconButton("back", "Back", () => show("home")), "Settings")
        : h("div", { class: "brand" }, h("img", { src: "icon.svg", alt: "", width: 20, height: 20 }), "Bypass"),
      dev() ? TABS.filter(([v]) => v !== "home" || S.power.available).map(([v, label]) =>
        h("button", { class: "tab", "aria-current": ui.view === v ? "page" : null, onclick: () => show(v) }, label)) : null,
      back ? null : h("span", { class: "gear" }, iconButton("gear", "Settings", () => show("settings"),
        { "aria-current": ui.view === "settings" ? "page" : null }))];
  });
}

function show(view) {
  if (!dev() && !["home", "settings"].includes(view)) view = "home";
  if (view === "home" && !S.power.available) view = "apps";
  ui.view = view;
  for (const v of ["home", "apps", "logs", "diagnose", "settings"]) $("view-" + v).hidden = v !== view;
  if (view === "diagnose" && !S.jobs.checks.result && !S.jobs.checks.running) act("checks");
  window.scrollTo(0, 0);
  renderAll();
}

// ------------------------------------------------------------------ home: the switch
const HEAD = { on: "Bypass is on", off: "Bypass is off", starting: "Turning on", stopping: "Turning off" };
function renderPower() {
  const p = S.power, host = $("home-power");
  if (!p.available) return;
  let box = host.querySelector(".power");
  if (!box) {                             // built once, so the switch can glide
    const sw = h("button", { class: "big", role: "switch", "aria-label": "Bypass" }, h("span", { class: "knob" }, icon("power")));
    sw.addEventListener("click", async () => {
      if (sw.getAttribute("aria-disabled") === "true") return;
      const on = sw.getAttribute("aria-checked") !== "true";
      ui.pending = on ? "starting" : "stopping";
      renderPower();
      const r = await act("power", { on });
      if (r.error) ui.pending = null;
      renderPower();
    });
    box = h("div", { class: "power" }, sw, h("div", {}, h("h1", {}), h("p", { "aria-live": "polite" })));
    host.replaceChildren(box);
  }
  if (ui.pending && (p.state === (ui.pending === "starting" ? "on" : "off") || p.error)) ui.pending = null;
  const state = ui.pending || p.state;
  const busy = state === "starting" || state === "stopping";
  const text = ui.pending && p.state !== ui.pending ? (state === "starting" ? "Just a moment." : "Putting your settings back.") : p.text;
  const sw = box.querySelector(".big");
  sw.setAttribute("aria-checked", String(state === "on" || state === "starting"));
  sw.classList.toggle("busy", busy);
  sw.setAttribute("aria-disabled", String(busy || !!p.via));      // not `disabled`: that drops the keyboard focus
  box.classList.toggle("bad", state === "on" && ["problem", "offline"].includes(p.level));
  box.classList.toggle("error", !!p.error && !ui.pending);
  if (box.querySelector("h1").textContent !== HEAD[state]) box.querySelector("h1").textContent = HEAD[state];
  if (box.querySelector("p").textContent !== text) box.querySelector("p").textContent = text;
}

function renderAlert() {
  region("home-alert", [S.leftover_proxy], () => S.leftover_proxy && h("div", { class: "note" },
    h("p", {}, "Bypass was interrupted, so some apps may be offline."),
    h("button", { class: "btn", onclick: () => act("restore-proxy") }, "Fix")));
}

// What would help right now, at most two lines.
function renderNotes() {
  const p = S.power, notes = [];
  if (p.state === "on") {
    for (const x of p.hints || []) {
      if (x.kind === "restart" && ui.hideRestart === p.session) continue;
      notes.push(h("div", { class: "note" }, h("p", {}, x.text), x.action === "relay_on"
        ? h("button", { class: "btn", disabled: S.jobs.relay.running, onclick: () => ubisoft(true) }, "Fix")
        : iconButton("x", "Dismiss", () => { ui.hideRestart = p.session; renderAll(); })));
    }
    if (S.store_apps && ["off", "partly"].includes(S.store_apps.status) && !S.prefs.store_note_done) {
      notes.push(h("div", { class: "note" }, h("p", {}, "Microsoft Store apps are offline while Bypass is on."),
        h("button", { class: "btn", disabled: S.jobs.store.running, onclick: () => storeApps(true) }, "Fix"),
        iconButton("x", "Dismiss", () => act("prefs", { store_note_done: true }))));
    }
  }
  region("home-notes", [p.state, p.hints, S.store_apps, S.jobs.store.running, S.jobs.relay.running, ui.hideRestart, S.prefs.store_note_done], () => notes.slice(0, 2));
}

// ------------------------------------------------------------------ home: exclusions
async function addSite(site) {
  const r = await act("exclude-site", { site });
  if (!r.error) { ui.addSite = false; renderExclude(); }
  return !r.error;
}

function siteForm() {
  const input = h("input", { class: "input", placeholder: "library.example.edu", "aria-label": "Website to exclude",
    spellcheck: "false", autocomplete: "off", autocapitalize: "off",
    onkeydown: (e) => { if (e.key === "Escape") { ui.addSite = false; renderExclude(); } } });
  return h("form", { onsubmit: async (e) => { e.preventDefault(); if (!input.value.trim() || !await addSite(input.value)) input.focus(); } },
    input, h("button", { class: "btn primary" }, "Add"));
}

function renderExclude() {
  const x = S.exclude;
  region("home-exclude", [S.power.available, x, ui.addSite], () => {
    const rows = [
      ...x.apps.map((a) => h("div", { class: "item" }, appIcon(a), h("div", { class: "what name" }, a.name),
        iconButton("x", "Remove " + a.name, () => act("unexclude", { exe: a.exe })))),
      ...x.sites.map((s) => h("div", { class: "item" }, h("span", { class: "tile-ico" }, icon("globe")), h("div", { class: "what name" }, s),
        iconButton("x", "Remove " + s, () => act("unexclude", { site: s }))))];
    return [
      h("div", { class: "heading" }, h("h2", {}, "Exclusions")),
      h("p", { class: "about" }, "These open without Bypass. Add anything that only works on your local network, like a campus or office website."),
      h("div", { class: "group" }, rows,
        h("div", { class: "add-row" }, ui.addSite ? siteForm() : [
          h("button", { class: "btn plain", onclick: () => { ui.addSite = true; renderExclude(); $("home-exclude").querySelector("input").focus(); } }, icon("plus"), "Website"),
          h("button", { class: "btn plain", onclick: pickApp }, icon("plus"), "App"),
          x.suggest ? h("button", { class: "btn plain", title: "The name of the network you are on", onclick: () => addSite(x.suggest) }, icon("plus"), h("span", { class: "cut" }, x.suggest)) : null]))];
  });
}

async function pickApp() {
  const { programs = [] } = await act("programs");
  let resolvePick;
  const picked = new Promise((r) => { resolvePick = r; });
  dialog({ title: "Exclude an app",
    body: programs.length ? h("div", { class: "pick" }, programs.map((p) =>
      h("button", { onclick: () => { resolvePick(p.path); closeDialog(null); } }, appIcon(p), p.name)))
      : h("p", {}, "Choose the app's program file."),
    buttons: [{ label: "Browse", value: "browse", first: true }, CANCEL] }).then(resolvePick);
  let path = await picked;
  if (path === "browse") path = await browse();
  if (path) act("exclude-app", { path });
}

// The native file dialog runs in the backend; its answer arrives with the state.
async function browse() {
  if (ui.browsing) return null;
  const before = S.jobs.browse.finished;
  const wait = new Promise((r) => { ui.browsing = { before, done: r }; });
  await act("browse");
  const r = await wait;
  if (r.error) toast(r.error);
  if (!r.unavailable) return r.error ? null : r.path;
  const v = await dialog({ title: "Choose a program", body: h("label", { class: "field" }, "Full path", h("input", { class: "input", id: "path" })),
    buttons: [CANCEL, { label: "Choose", value: "ok", primary: true }], read: () => ({ path: $("path").value.trim() }) });
  return v && v.path;
}
function followBrowse() {
  const j = S.jobs.browse, b = ui.browsing;
  if (!b || j.running || j.finished === b.before) return;
  ui.browsing = null;
  b.done(j.error ? { error: "The file dialog didn't open." } : j.result || {});
}

// ------------------------------------------------------------------ settings
const setting = (name, about, control) => h("div", { class: "item set" },
  h("div", { class: "what" }, h("div", { class: "name" }, name), about ? h("small", {}, about) : null), control);
const waiting = () => h("span", { class: "row dim" }, h("span", { class: "spin" }), "Waiting for Windows");

function renderSettings() {
  const p = S.prefs, win = S.platform === "windows";
  region("view-settings", [p, S.signin, S.steam_autostart, S.relay, S.store_apps, S.tor_available, S.leftover_proxy, S.jobs.relay.running,
    S.jobs.store.running, S.jobs.report, S.power.available], () => {
    const relayOn = S.relay && S.relay.sites.length > 0 && S.relay.status === "ok";
    const st = S.store_apps, rep = S.jobs.report.result;
    const general = [
      setting("Theme", null, h("div", { class: "choice", role: "group", "aria-label": "Theme" }, [["system", "Auto"], ["light", "Light"], ["dark", "Dark"]].map(([v, l]) =>
        h("button", { "aria-pressed": String(p.theme === v), onclick: () => { applyTheme(v); act("prefs", { theme: v }); } }, l)))),
      S.signin !== null ? setting("Turn on when I sign in", "Bypass starts with Windows, as an icon by the clock.",
        toggle(S.signin, "Turn on when I sign in", (on) => act("signin", { on }))) : null];
    const fixes = win ? [
      S.relay ? setting("Ubisoft fix", "Turn on if Ubisoft Connect can't connect.", S.jobs.relay.running ? waiting()
        : toggle(relayOn, "Ubisoft fix", (on) => ubisoft(on))) : null,
      st ? setting("Microsoft Store apps", "Let them use Bypass. Windows asks for permission once.", S.jobs.store.running ? waiting()
        : st.status === "allowed" && !st.mine ? h("span", { class: "dim" }, "Allowed")
          : toggle(st.status === "allowed", "Microsoft Store apps", (on) => storeApps(on))) : null] : [];
    const help = [
      setting("Report a problem", rep ? "Saved as " + rep.name + "." : "Saves a file you can send to whoever helps you. Names, accounts and passwords are removed.",
        rep ? h("button", { class: "btn", onclick: () => act("reveal", { path: rep.path }) }, "Show file")
          : h("button", { class: "btn", disabled: S.jobs.report.running, onclick: () => act("report") }, S.jobs.report.running ? h("span", { class: "spin" }) : null, "Save")),
      S.power.available ? setting("Developer mode", "Single apps, live logs and network diagnosis.",
        toggle(p.developer, "Developer mode", (on) => act("prefs", { developer: on }))) : null];
    const extra = dev() ? [
      S.steam_autostart !== null ? setting("Start Steam through Bypass when I sign in", "Replaces Steam's own sign-in entry until you turn this off.",
        toggle(S.steam_autostart, "Start Steam through Bypass", (on) => act("steam-autostart", { on }))) : null,
      setting("Remember apps I open", null, toggle(p.remember_recent, "Remember apps I open", (on) => act("prefs", { remember_recent: on }))),
      setting("Tor as a last resort", S.tor_available ? "For sites nothing else reaches. Slower." : "Needs Tor, which isn't installed.",
        S.tor_available ? toggle(p.tor, "Tor", (on) => act("prefs", { tor: on })) : h("button", { class: "btn", onclick: () => act("open-link", { name: "tor" }) }, "Get Tor"))] : [];
    const block = (title, rows) => rows.some(Boolean) ? [h("div", { class: "heading" }, h("h2", {}, title)), h("div", { class: "group" }, rows)] : [];
    return [block("General", general), block("Fixes", fixes), block("Advanced", extra), block("Help", help),
      h("div", { class: "footer" }, h("span", {}, "Version " + S.version), h("button", { class: "btn plain", onclick: quit }, "Quit Bypass"))];
  });
}

async function ubisoft(on) {
  if (on) {
    const ok = await dialog({ title: "Fix Ubisoft Connect?",
      body: [h("p", {}, "This network replaces Ubisoft's secure connection with its own, so Ubisoft refuses it. Bypass can carry that one connection itself."),
        h("ul", { class: "points" },
          h("li", {}, "Windows asks to trust a certificate made on this PC. Click Yes."),
          h("li", {}, "It works for Ubisoft's connection server only, and Bypass still checks Ubisoft's real certificate."),
          h("li", {}, "Bypass can read that one connection, on this PC. Turning this off removes the certificate."))],
      buttons: [CANCEL, { label: "Continue", value: "ok", primary: true }] });
    if (!ok) { ui.sig["view-settings"] = null; renderAll(); return; }
  }
  await act("relay", { on });
  if (on && S.power.state === "on") toast("Turn Bypass off and on again to use it.");
}

async function storeApps(on) {
  if (on) {
    const ok = await dialog({ title: "Let Store apps use Bypass?",
      body: h("p", {}, "Windows keeps apps from the Microsoft Store (Xbox, Mail, Netflix) from reaching other programs on this PC, and so from using Bypass. Windows will ask for administrator permission to allow it. You can undo this here."),
      buttons: [CANCEL, { label: "Continue", value: "ok", primary: true }] });
    if (!ok) { ui.sig["view-settings"] = null; renderAll(); return; }
  }
  act("store-apps", { on });
}

async function quit() {
  const running = S.sessions.filter(live);
  const apps = running.filter((s) => !s.hold).map((s) => s.name);
  if (running.length && !await dialog({ title: "Quit Bypass?",
    body: h("p", {}, apps.length ? "This turns Bypass off and closes " + apps.join(", ") + "." : "This turns Bypass off."),
    buttons: [CANCEL, { label: "Quit", value: "ok", primary: true }] })) return;
  ui.quitting = true;
  await act("quit", { stop_sessions: true });
  window.close();
}

// ------------------------------------------------------------------ developer: apps
async function startApp(tile, more) {
  if (ui.starting.has(tile.id)) return;
  ui.starting.add(tile.id);
  renderTiles();
  let body = { app_id: tile.id, ...(more || {}) };
  try {
    for (let i = 0; i < 3; i++) {
      const r = await api("start", body);
      if (r.need_consent || r.need_restart) {
        const ok = await dialog(r.need_consent
          ? { title: r.name + " uses the Windows proxy setting", body: h("p", {}, r.scope_text), buttons: [CANCEL, { label: "Open", value: "ok", primary: true }] }
          : { title: r.name + " is already open", body: h("p", {}, r.text), buttons: [CANCEL, { label: "Restart it", value: "ok", primary: true }] });
        if (!ok) return;
        body = { ...body, consent: true, ...(r.need_restart ? { restart: true } : { remember: true }) };
        continue;
      }
      if (r.error || r.note) toast(r.error || r.note);
      return;
    }
  } catch (e) {
    toast(e.message);
  } finally {
    ui.starting.delete(tile.id);
    await poll();
  }
}

async function tileOptions(t) {
  const canSystem = S.platform === "windows" && t.scope !== "system";
  const v = await dialog({ title: t.name,
    body: [h("p", {}, t.scope_text), t.path ? h("div", { class: "path" }, t.path) : null,
      h("label", { class: "field" }, "Extra options", h("input", { class: "input", id: "args", value: t.args || "", spellcheck: "false" })),
      canSystem ? h("label", { class: "tick" }, h("input", { type: "checkbox", id: "sys" }), "Use the Windows proxy setting instead") : null],
    buttons: [t.kind === "custom" ? { label: "Remove", value: "remove", first: true } : null, CANCEL, { label: "Open", value: "open", primary: true }].filter(Boolean),
    read: () => ({ args: $("args").value, use_system: !!($("sys") && $("sys").checked) }) });
  if (!v) return;
  if (v.button === "remove") act("remove-recent", { id: t.id });
  else startApp(t, { args: v.args, use_system: v.use_system });
}

async function addTile() {
  const path = await browse();
  if (path) act("add-app", { path });
}

function renderTiles() {
  region("apps-tiles", [S.apps, [...ui.starting], S.power.state], () => [
    h("div", { class: "heading" }, h("h2", {}, "Open one app through Bypass")),
    h("div", { class: "tiles" }, S.apps.map((t) => {
      const s = t.session && S.sessions.find((x) => x.id === t.session), busy = ui.starting.has(t.id);
      return h("div", { class: "tile" + (s ? " live" : "") },
        h("button", { class: "open", disabled: busy || t.missing || !!s, onclick: () => startApp(t) }, appIcon(t),
          h("span", { class: "grow" }, h("div", { class: "name" }, t.name),
            h("small", {}, busy ? "Opening" : s ? "Running" : t.missing ? "Not found" : t.scope === "system" ? "Windows proxy" : "This app only"))),
        iconButton("dots", "Options for " + t.name, () => tileOptions(t)));
    }), h("div", { class: "tile" }, h("button", { class: "open", onclick: addTile }, h("span", { class: "tile-ico" }, icon("plus")), h("span", { class: "name" }, "Add an app"))))]);
}

const MODE = { flag: "Browser setting, this app only", env: "Proxy variables, this app only", system: "Windows proxy setting", namespace: "Private network, this app only" };
function counts(s) {
  const c = s.counts || {};
  return [["direct", "direct"], ["alternative", "split"], ["relay", "relay"], ["tor", "Tor"]].filter(([k]) => c[k]).map(([k, l]) => c[k] + " " + l)
    .concat(s.failed ? [s.failed + " failed"] : []).join(", ") || "none yet";
}
function details(s) {
  const line = (k, v) => v ? [h("dt", {}, k), h("dd", {}, v)] : [];
  return h("dl", { class: "kv" }, line("Connections", counts(s)), line("Reached through", MODE[s.mode]), line("Local proxy", s.port && "127.0.0.1:" + s.port),
    line("Failed", (s.failed_hosts || []).join(", ")), line("Unverified", (s.unverified_hosts || []).join(", ")),
    line("Went around Bypass", (s.around || []).join(", ")), line("Message", s.technical));
}
function renderRunning() {
  const list = S.sessions.filter(shown);
  region("apps-running", list.map((s) => [s.id, s.phase, s.state, s.name, ui.open.has(s.id) && [s.counts, s.failed, s.failed_hosts, s.unverified_hosts, s.around, s.port]]), () => list.length ? [
    h("div", { class: "heading" }, h("h2", {}, "Running")),
    h("div", { class: "group" }, list.map((s) => {
      const t = S.apps.find((a) => a.id === s.app_id || (a.path && a.path === s.path)) || s;
      const open = ui.open.has(s.id), quiet = ["connected", "alternative"].includes(s.state.level);
      return h("div", { class: "session" }, h("div", { class: "item" }, s.hold ? h("span", { class: "tile-ico" }, icon("power")) : appIcon(t),
        h("div", { class: "what" }, h("div", { class: "name" }, s.name), h("small", {}, h("span", { class: "level " + s.state.level }, s.state.label), quiet ? "" : ". " + s.state.detail)),
        h("button", { class: "btn plain", "aria-expanded": String(open), onclick: () => { open ? ui.open.delete(s.id) : ui.open.add(s.id); renderRunning(); } }, open ? "Less" : "Details"),
        live(s) ? h("button", { class: "btn", disabled: s.state.label === "Stopping", onclick: () => act("stop", { id: s.id }) }, "Stop")
          : h("button", { class: "btn", onclick: () => act("dismiss", { id: s.id }) }, "Dismiss")),
      open ? details(s) : null);
    }))] : []);
}

// ------------------------------------------------------------------ developer: logs
function logLine(raw) {
  const m = raw.match(/^(\d\d:\d\d:\d\d) \[bypassd\] (.*)$/);
  const text = m ? m[2] : raw;
  const cls = /unreachable|failed|refused|cannot resolve|error|no method/.test(text) ? "bad" : /-> (split|decoy|tunnel)/.test(text) ? "via" : "";
  return h("div", { class: cls }, m ? h("time", {}, m[1] + "  ") : null, text);
}
function renderLogs() {
  if (ui.view !== "logs") return;
  const list = [...S.sessions].reverse();
  if (!list.some((s) => s.id === ui.logSession)) ui.logSession = null;
  const s = list.find((x) => x.id === ui.logSession) || list.find(live) || list[0];
  region("view-logs", [list.map((x) => [x.id, x.name, live(x)]), s && s.id, S.activity.length], () => {
    if (!s) return [h("p", { class: "empty" }, "Nothing has run yet. Turn Bypass on, and every connection it handles is listed here."),
      S.activity.length ? h("pre", { class: "log" }, S.activity.map((a) => h("div", {}, h("time", {}, new Date(a.t * 1000).toLocaleTimeString() + "  "), a.text))) : null];
    return [h("div", { class: "toolbar" },
      h("input", { class: "input", placeholder: "Filter, for example a site or \"split\"", "aria-label": "Filter", value: ui.logFilter,
        oninput: (e) => { ui.logFilter = e.target.value; ui.logSig = null; renderLogs(); } }),
      list.length > 1 ? h("div", { class: "choice" }, list.slice(0, 4).map((x) => h("button", { "aria-pressed": String(x.id === s.id),
        onclick: () => { ui.logSession = x.id; renderLogs(); } }, x.name + (live(x) ? "" : " (ended)")))) : null,
      h("span", { class: "grow" }),
      h("button", { class: "btn", onclick: () => navigator.clipboard.writeText(s.log.join("\n")).then(() => toast("Copied."), () => toast("Couldn't copy.")) }, "Copy"),
      h("button", { class: "btn", onclick: () => act("open-logs", { id: s.id }) }, "Open folder")),
    h("pre", { class: "log", id: "log", tabindex: "0" })];
  });
  const box = $("log");
  if (!s || !box) return;
  const q = ui.logFilter.trim().toLowerCase();
  const lines = q ? s.log.filter((l) => l.toLowerCase().includes(q)) : s.log;
  const sig = s.id + lines.length + (lines[lines.length - 1] || "") + q;
  if (ui.logSig === sig && box.childElementCount) return;
  ui.logSig = sig;
  const end = box.scrollTop + box.clientHeight >= box.scrollHeight - 30;
  box.replaceChildren(...(lines.length ? lines.map(logLine) : [h("div", {}, q ? "No line matches." : "No connections yet.")]));
  if (end) box.scrollTop = box.scrollHeight;
}

// ------------------------------------------------------------------ developer: diagnosis
const step = (state, title, text, more) => h("li", {}, mark(state), h("div", { class: "grow" }, title, h("small", {}, text)), more);
function renderDiagnose() {
  const j = S.jobs.diagnose, r = j.result;
  region("diag-site", [j], () => {
    const input = h("input", { class: "input", value: ui.diagSite, placeholder: "store.steampowered.com", "aria-label": "Website to test", spellcheck: "false", autocapitalize: "off",
      oninput: (e) => { ui.diagSite = e.target.value; } });
    return [h("div", { class: "heading" }, h("h2", {}, "How does this network treat a site?")),
      h("p", { class: "about" }, "Tests each step of a connection and compares it with a variation, to tell DNS blocking, name filtering and interception apart."),
      h("form", { class: "toolbar", onsubmit: (e) => { e.preventDefault(); act("diagnose", { site: input.value }); } },
        input, h("button", { class: "btn primary", disabled: j.running }, j.running ? h("span", { class: "spin" }) : null, "Test")),
      j.error ? h("p", { class: "empty" }, "The test stopped: " + j.error) : null,
      r ? h("div", { class: "group" }, h("ul", { class: "steps" }, r.steps.map((s) => step(s.state, s.title, s.text)),
        j.running ? step("busy", "Testing", r.host) : null),
      r.headline ? h("div", { class: "verdict" }, h("h2", {}, r.headline), h("p", {}, r.text), r.bypass_helps ? h("p", {}, "Bypass can reach this site here.") : null) : null) : null];
  });
  const c = S.jobs.checks, t = S.jobs.test, busy = c.running || t.running;
  region("diag-pc", [c, t], () => [
    h("div", { class: "heading" }, h("h2", {}, "This PC"), h("button", { class: "btn", disabled: busy, onclick: () => { act("checks"); act("test"); } }, busy ? h("span", { class: "spin" }) : null, "Check again")),
    h("div", { class: "group" }, h("ul", { class: "steps" },
      (c.result || []).map((x) => step(x.state, x.title, x.text, x.fix ? h("button", { class: "btn", onclick: () => fix(x.fix) }, x.fix_label) : null)),
      ((t.result && t.result.sites) || []).map((x) => step(x.ok ? "ok" : "bad", x.label, x.text)),
      busy ? step("busy", "Checking", "") : null))]);
}
function fix(what) {
  if (what === "restore_proxy") act("restore-proxy").then(() => act("checks"));
  else if (what === "link_tor") act("open-link", { name: "tor" });
  else if (what === "relay_repair") ubisoft(true);
  else if (what === "steam_autostart") act("steam-autostart", { on: true }).then(() => act("checks"));
}

// ------------------------------------------------------------------ first run
function renderSetup() {
  const el = $("setup");
  el.hidden = S.prefs.first_run_done || ui.setupDone;
  if (el.hidden) return;
  region("setup", [1], () => h("div", {},
    h("img", { src: "icon.svg", alt: "", width: 56, height: 56 }),
    h("h1", {}, "Some networks block apps and websites."),
    h("p", {}, "Bypass opens them again. It works on this PC only: there is no VPN, no account and no server in between."),
    h("p", {}, "While it is on, your apps and browsers go through Bypass using the Windows proxy setting. When you turn it off, everything is put back."),
    h("button", { class: "btn primary wide", onclick: () => { ui.setupDone = true; act("prefs", { first_run_done: true }); renderAll(); } }, "Get started")));
}

// ------------------------------------------------------------------ frame
const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");
function applyTheme(t) {
  if (t === "system") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", t);
  $("theme-color").setAttribute("content", t === "dark" || (t === "system" && darkQuery.matches) ? "#17191c" : "#f4f5f7");
}
darkQuery.addEventListener("change", () => S && applyTheme(S.prefs.theme));

function renderAll() {
  if (!S) return;
  if (S.nav && S.nav.seq !== ui.nav) { ui.nav = S.nav.seq; show(S.nav.view); return; }
  if ((ui.view === "home" && !S.power.available) || (!dev() && !["home", "settings"].includes(ui.view))) { show("home"); return; }
  const wasDev = ui.wasDev;
  ui.wasDev = dev();
  if (wasDev !== undefined && wasDev !== ui.wasDev) window.resizeTo(ui.wasDev ? 1000 : 480, 680);
  applyTheme(S.prefs.theme);
  renderTop();
  renderSetup();
  renderAlert();
  renderPower();
  renderNotes();
  renderExclude();
  renderSettings();
  if (dev()) { renderRunning(); renderTiles(); renderLogs(); renderDiagnose(); }
}

let polling = null;
function poll() {
  polling = polling || (async () => {
    try {
      S = await api("state");
      ui.fails = 0;
      $("offline").hidden = true;
      followBrowse();
    } catch (e) {
      if (++ui.fails >= 3 && !ui.quitting) $("offline").hidden = false;
      return;
    } finally {
      polling = null;
    }
    renderAll();
  })();
  return polling;
}

document.addEventListener("DOMContentLoaded", async () => {
  await hello();
  await poll();
  setInterval(poll, 1000);
});

// Tell the backend the page is going away. (A reloaded page asks for news again at once.)
window.addEventListener("pagehide", () => {
  fetch("/api/bye", { method: "POST", keepalive: true, body: "{}",
    headers: { "X-Bypass-Token": TOKEN, "Content-Type": "application/json" } }).catch(() => {});
});

// With the icon by the clock, closing the window leaves Bypass on. Without it, closing ends it.
window.addEventListener("beforeunload", (e) => {
  if (!ui.quitting && S && S.windowed && !S.tray && S.sessions.some(live)) {
    e.preventDefault();
    e.returnValue = "";
  }
});
