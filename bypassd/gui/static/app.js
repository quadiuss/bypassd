/* Bypass desktop app: the window. All state comes from the local backend (/api/state);
   nothing here decides how apps connect. User data is always inserted as text, never HTML. */
"use strict";

// ------------------------------------------------------------------ backend link
const TOKEN = (() => {
  const m = location.hash.match(/k=([\w-]+)/);
  if (m) {
    try { sessionStorage.setItem("bypass-token", m[1]); } catch (e) { /* private mode */ }
    history.replaceState(null, "", location.pathname);
    return m[1];
  }
  try { return sessionStorage.getItem("bypass-token") || ""; } catch (e) { return ""; }
})();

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
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const $ = (id) => document.getElementById(id);

const ICONS = {
  play: '<svg viewBox="0 0 16 16"><path fill="currentColor" d="M4.5 2.9v10.2c0 .6.7 1 1.2.6l7.6-5.1a.7.7 0 0 0 0-1.2L5.7 2.3c-.5-.4-1.2 0-1.2.6z"/></svg>',
  stop: '<svg viewBox="0 0 16 16"><rect x="3.5" y="3.5" width="9" height="9" rx="1.5" fill="currentColor"/></svg>',
  folder: '<svg viewBox="0 0 20 20"><path fill="currentColor" d="M2 5.5A1.5 1.5 0 0 1 3.5 4h4l2 2h7A1.5 1.5 0 0 1 18 7.5v7a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 2 14.5z"/></svg>',
  globe: '<svg viewBox="0 0 20 20"><circle cx="10" cy="10" r="7.5" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M2.5 10h15M10 2.5c2.2 2.3 2.2 12.7 0 15M10 2.5c-2.2 2.3-2.2 12.7 0 15" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>',
  check: '<svg viewBox="0 0 12 12"><path d="M2.5 6.2 5 8.5l4.5-5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  warn: '<svg viewBox="0 0 12 12"><path d="M6 2.8v3.8" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="6" cy="9" r="1" fill="currentColor"/></svg>',
  x: '<svg viewBox="0 0 12 12"><path d="m3.2 3.2 5.6 5.6m0-5.6L3.2 8.8" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>',
  info: '<svg viewBox="0 0 12 12"><circle cx="6" cy="3.3" r="1" fill="currentColor"/><path d="M6 5.5v3.6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>',
  shield: '<svg viewBox="0 0 20 20" width="18" height="18"><path d="M10 2 3.5 4.5v5c0 4 2.8 6.9 6.5 8.5 3.7-1.6 6.5-4.5 6.5-8.5v-5z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><path d="m7 10 2 2 4-4.2" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  alert: '<svg viewBox="0 0 20 20" width="18" height="18"><path d="M10 2.8 1.8 17h16.4z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><path d="M10 8v4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/><circle cx="10" cy="14.5" r="1" fill="currentColor"/></svg>',
  spark: '<svg viewBox="0 0 20 20" width="18" height="18"><path d="M10 2.5v4M10 13.5v4M2.5 10h4M13.5 10h4M4.7 4.7l2.8 2.8M12.5 12.5l2.8 2.8M4.7 15.3l2.8-2.8M12.5 7.5l2.8-2.8" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>',
};
const icon = (name, cls) => h("span", { class: "ico " + (cls || ""), html: ICONS[name], "aria-hidden": "true" });

function stateIcon(state) {
  if (state === "busy") return h("span", { class: "state-ico busy" }, h("span", { class: "spinner" }));
  const name = { ok: "check", warn: "warn", error: "x", info: "info" }[state] || "info";
  return h("span", { class: "state-ico " + state, html: ICONS[name], "aria-label": state });
}

function monogram(id, name) {
  if (id === "everything") return h("span", { class: "mono-ico everything", html: ICONS.globe });
  if (id === "browse") return h("span", { class: "mono-ico browse", html: ICONS.folder });
  return h("span", { class: "mono-ico " + (id || "custom") }, (name || "?").trim().charAt(0).toUpperCase());
}

function toast(text, kind) {
  const el = h("div", { class: "toast " + (kind || "") }, text);
  $("toasts").append(el);
  setTimeout(() => el.remove(), kind === "error" ? 7000 : 4000);
}

function modal({ title, body, confirm, cancel = "Cancel", extra }) {
  return new Promise((resolve) => {
    const root = $("modal");
    const close = (v) => { root.hidden = true; root.replaceChildren(); document.removeEventListener("keydown", onKey); resolve(v); };
    const onKey = (e) => { if (e.key === "Escape") close(null); };
    const ok = h("button", { class: "btn primary", onclick: () => close(extra ? extra.value() : true) }, confirm);
    root.replaceChildren(h("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": title },
      h("div", { class: "body" }, h("h2", {}, title), body, extra ? extra.el : null),
      h("div", { class: "foot" }, cancel ? h("button", { class: "btn", onclick: () => close(null) }, cancel) : null, ok)));
    root.hidden = false;
    document.addEventListener("keydown", onKey);
    ok.focus();
  });
}

const fmtTime = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

// ------------------------------------------------------------------ UI state
const ui = {
  view: "home", selected: null, args: "", useSystem: false, starting: false,
  open: new Set(), lastSig: {}, setupStep: 0, browsing: false, fails: 0,
};
let S = null;   // last state from the backend

// Re-render a region only when what it shows has changed (keeps focus and scroll).
function region(id, sigValue, render) {
  const sig = JSON.stringify(sigValue);
  if (ui.lastSig[id] === sig) return;
  ui.lastSig[id] = sig;
  $(id).replaceChildren(...[].concat(render()).filter(Boolean));
}
const rerender = () => { ui.lastSig = {}; renderAll(); };

// ------------------------------------------------------------------ Home
function renderBanner() {
  region("home-banner", [S.leftover_proxy], () => S.leftover_proxy ? h("div", { class: "banner warn" },
    icon("alert"),
    h("p", {}, h("b", {}, "Your Windows proxy setting wasn't put back. "),
      "An earlier session ended unexpectedly, so some apps may be offline."),
    h("button", { class: "btn", onclick: () => act("restore-proxy") }, "Restore Windows proxy settings")) : null);
}

const MODE_WORDS = {
  flag: "A browser setting for this app only", env: "Proxy settings for this app only",
  system: "The Windows proxy setting (other apps may use it too)", namespace: "A private network for this app",
};

function sessionCard(s) {
  const st = s.state;
  const done = s.phase === "done";
  const stopping = st.level === "busy" && st.label === "Stopping";
  const buttons = [];
  if (!done) {
    buttons.push(h("button", { class: "btn danger", disabled: stopping, onclick: () => act("stop", { id: s.id }) },
      stopping ? h("span", { class: "spinner" }) : h("span", { html: ICONS.stop, class: "ico" }), stopping ? "Stopping…" : "Stop"));
  } else {
    if (s.problem && s.problem.action === "restart") {
      buttons.push(h("button", { class: "btn primary", onclick: () => startApp(sessionApp(s), { restart: true }) },
        s.problem.action_label));
    }
    buttons.push(h("button", { class: "btn", onclick: () => act("dismiss", { id: s.id }) }, "Dismiss"));
  }
  const c = s.counts || {};
  const total = (c.direct || 0) + (c.alternative || 0) + (c.relay || 0) + (c.tor || 0);
  const details = h("details", { class: "more", ...(ui.open.has(s.id) ? { open: true } : {}),
    ontoggle: (e) => { e.target.open ? ui.open.add(s.id) : ui.open.delete(s.id); } },
    h("summary", {}, "Technical details"),
    h("div", { class: "inner" },
      h("dl", { class: "kv" },
        h("dt", {}, "Connected through"), h("dd", {}, MODE_WORDS[s.mode] || (s.hold ? MODE_WORDS.system : "—")),
        h("dt", {}, "Local proxy"), h("dd", {}, s.port ? "127.0.0.1:" + s.port : "—"),
        h("dt", {}, "Connections"), h("dd", {}, total + " ok" +
          (total ? ` (direct ${c.direct || 0}, alternative ${c.alternative || 0}, relay ${c.relay || 0}, Tor ${c.tor || 0})` : "") +
          (s.failed ? `, ${s.failed} failed` : "")),
        s.tor ? [h("dt", {}, "Tor fallback"), h("dd", {}, "On")] : null,
        s.technical ? [h("dt", {}, "Message"), h("dd", { class: "mono" }, s.technical)] : null),
      s.log && s.log.length ? h("div", { class: "log" }, s.log.join("\n")) : h("p", { class: "empty" }, "No connections logged yet.")));
  return h("div", { class: "card session" },
    h("div", { class: "head" },
      monogram(s.app_id || (s.hold ? "everything" : "custom"), s.name),
      h("div", { class: "grow" },
        h("div", { class: "row" }, h("span", { class: "title ellipsis" }, s.name),
          s.scope === "system" && !done ? h("span", { class: "tag system" }, "Windows proxy setting on") :
            !done ? h("span", { class: "tag" }, "Only this app") : null),
        h("div", { class: "status " + st.level }, h("span", { class: "dot" }), st.label)),
      ...buttons),
    h("p", { class: "detail" }, st.detail),
    details);
}

// The app a finished session ran, as a launcher selection (to start it again).
function sessionApp(s) {
  const args = (s.args || []).map((a) => (/\s/.test(a) ? '"' + a + '"' : a)).join(" ");
  const known = s.app_id && S.apps.find((a) => a.id === s.app_id);
  if (known) return { ...known, args };
  return { id: "custom", name: s.name, path: s.path, args };
}

function renderSessions() {
  const list = S.sessions;
  const sig = list.map((s) => [s.id, s.state, s.counts, s.failed, s.phase, s.port, s.mode, ui.open.has(s.id) ? s.log : 0]);
  region("home-sessions", sig, () => list.length ? h("div", { class: "sessions" },
    h("h2", { class: "section-title" }, list.some((s) => s.phase !== "done") ? "Running" : "Recent sessions"),
    list.map(sessionCard)) : null);
}

function selectApp(app) {
  ui.selected = app;
  ui.useSystem = false;
  if (app && app.args !== undefined) ui.args = app.args;
  else ui.args = "";
  rerender();
}

async function browse() {
  ui.browsing = true;
  renderLauncher();
  await act("browse");
  // the dialog result arrives through the "browse" job
}

function launcherSig() {
  return [S.apps.map((a) => a.id + a.path), S.recent, ui.selected && [ui.selected.id, ui.selected.path, ui.selected.scope_text],
    ui.useSystem, ui.starting, ui.browsing, S.sessions.filter((s) => s.phase !== "done").map((s) => s.app_id || s.path), S.platform];
}

function runningKey(app) {
  return S.sessions.some((s) => s.phase !== "done" && ((app.id !== "custom" && s.app_id === app.id) || (app.id === "custom" && s.path === app.path)));
}

function renderLauncher() {
  region("home-launcher", launcherSig(), () => {
    const tiles = S.apps.map((a) => h("button", { class: "tile", "aria-pressed": ui.selected && ui.selected.id === a.id ? "true" : "false",
      onclick: () => selectApp({ ...a }) },
      monogram(a.id, a.name),
      h("span", { class: "grow" }, h("div", { class: "name ellipsis" }, a.name),
        h("div", { class: "cap" }, runningKey(a) ? "Running" : a.scope === "system" ? "Windows proxy" : "Only this app"))));
    tiles.push(h("button", { class: "tile", disabled: ui.browsing, onclick: browse },
      monogram("browse"), h("span", { class: "grow" }, h("div", { class: "name" }, ui.browsing ? "Choosing…" : "Browse…"),
        h("div", { class: "cap" }, "Any other app"))));
    const recent = S.recent.length ? h("div", { class: "recent" }, h("span", { class: "label" }, "Recent:"),
      S.recent.map((r) => h("span", { class: "chip" },
        h("button", { class: "pick", title: (r.path || "") + (r.args ? " " + r.args : ""),
          onclick: () => pickRecent(r) }, r.name + (r.args ? " " + r.args : "")),
        h("button", { class: "icon-btn", "aria-label": "Remove " + r.name + " from recent apps",
          onclick: () => act("remove-recent", { path: r.path, args: r.args }) }, "×")))) : null;

    let panel = null;
    const sel = ui.selected;
    if (sel) {
      const busy = runningKey(sel);
      const sys = sel.scope === "system" || ui.useSystem;
      const scopeText = ui.useSystem && sel.scope !== "system"
        ? sel.name + " will use the Windows proxy setting while it runs, so other apps that follow that setting also go through Bypass. Sites that aren't blocked still connect normally, and your setting is put back when you stop."
        : sel.scope_text;
      const canOptions = sel.id !== "everything";
      panel = h("div", { class: "selected" },
        h("div", { class: "row" }, monogram(sel.id === "custom" ? "custom" : sel.id, sel.name),
          h("div", { class: "grow" }, h("div", { class: "name" }, h("b", {}, sel.name)),
            sel.path ? h("div", { class: "path ellipsis", title: sel.path }, sel.path) : null)),
        h("div", { class: "scope " + (sys ? "system" : "app") }, icon(sys ? "alert" : "shield"), h("div", {}, scopeText)),
        canOptions ? h("details", { class: "more", ...(ui.open.has("options") ? { open: true } : {}),
          ontoggle: (e) => { e.target.open ? ui.open.add("options") : ui.open.delete("options"); } },
          h("summary", {}, "Options"),
          h("div", { class: "inner stack" },
            h("div", { class: "field" }, h("label", { for: "args" }, "Extra options for " + sel.name + " (optional)"),
              h("input", { class: "input", id: "args", value: ui.args, placeholder: sel.id === "steam" ? "for example: -silent" : "",
                spellcheck: "false", autocomplete: "off", oninput: (e) => { ui.args = e.target.value; } })),
            S.platform === "windows" && sel.scope !== "system" ? h("label", { class: "check" },
              h("input", { type: "checkbox", ...(ui.useSystem ? { checked: true } : {}), onchange: (e) => { ui.useSystem = e.target.checked; renderLauncher(); } }),
              h("span", {}, "Use the Windows proxy setting", h("br"),
                h("span", { class: "muted small" }, "For apps that stay offline with the normal method. Other apps may be affected while it runs."))) : null)) : null,
        h("div", { class: "start-row" },
          h("button", { class: "btn primary big", disabled: ui.starting || busy, onclick: () => startApp(sel) },
            ui.starting ? h("span", { class: "spinner" }) : h("span", { class: "ico", html: ICONS.play }),
            ui.starting ? "Starting…" : busy ? "Running" : sel.id === "everything" ? "Turn on" : "Start " + sel.name),
          busy ? h("span", { class: "muted small" }, sel.name + " is already running through Bypass. Stop it above first.") : null));
    }
    return h("div", { class: "card" },
      h("h2", {}, "Choose an app"),
      h("p", { class: "lead" }, "Pick an app and press Start. Bypass opens it with a connection that works and shows how it's connecting."),
      h("div", { class: "tiles" }, tiles), recent, panel);
  });
}

function pickRecent(r) {
  const known = r.app_id && S.apps.find((a) => a.id === r.app_id);
  if (known) { selectApp({ ...known, args: r.args || "" }); return; }
  api("describe", { path: r.path }).then((d) => {
    if (d.error) { toast(d.error, "error"); return; }
    selectApp({ id: "custom", name: d.name, path: r.path, scope: d.scope, scope_text: d.scope_text, args: r.args || "" });
  }).catch((e) => toast(e.message, "error"));
}

async function startApp(sel, more) {
  if (ui.starting) return;
  ui.starting = true;
  renderLauncher();
  const body = { app_id: sel.id === "custom" ? null : sel.id, path: sel.id === "custom" ? sel.path : null,
    args: sel === ui.selected ? ui.args : (sel.args || ""), use_system: sel === ui.selected ? ui.useSystem : false, ...(more || {}) };
  try {
    let r = await api("start", body);
    if (r.need_consent) {
      const remember = h("input", { type: "checkbox" });
      const ok = await modal({
        title: r.key === "@everything" ? "Turn on Bypass for all apps?" : r.name + " will use the Windows proxy setting",
        body: h("div", {},
          h("p", { class: "muted" }, r.scope_text),
          h("ul", {},
            h("li", {}, "This only lasts while the session runs."),
            h("li", {}, "Other apps that follow the Windows proxy setting also go through Bypass meanwhile."),
            h("li", {}, "When you press Stop, your setting is put back exactly as it was. If something goes wrong, Bypass offers to restore it the next time it opens."))),
        extra: { el: h("label", { class: "check", style: "margin-top:16px" }, remember, h("span", {}, "Don't ask again for " + r.name)), value: () => ({ remember: remember.checked }) },
        confirm: r.key === "@everything" ? "Turn on" : "Start " + r.name,
      });
      if (!ok) return;
      r = await api("start", { ...body, consent: true, remember: ok.remember });
    }
    if (r.error) toast(r.error, "error");
    else if (r.session) { ui.open.delete(r.session); window.scrollTo({ top: 0, behavior: "smooth" }); }
  } catch (e) {
    toast(e.message, "error");
  } finally {
    ui.starting = false;
    poll();
  }
}

// ------------------------------------------------------------------ Settings
function toggle(checked, onchange, opts = {}) {
  const input = h("input", { type: "checkbox", role: "switch", ...(checked ? { checked: true } : {}),
    ...(opts.disabled ? { disabled: true } : {}), "aria-label": opts.label || "", onchange: (e) => onchange(e.target.checked) });
  return h("label", { class: "switch" }, h("span", { class: "state" }, checked ? "On" : "Off"), input, h("span", { class: "track" }));
}

function setting(name, desc, control, badge) {
  return h("div", { class: "setting" },
    h("div", { class: "text" }, h("div", { class: "name" }, name, badge ? h("span", { class: "badge" }, badge) : null),
      h("div", { class: "desc" }, desc)), control);
}

function renderSettings() {
  const p = S.prefs;
  const relayJob = S.jobs.relay;
  region("view-settings", [p, S.tor_available, S.signin, S.steam_autostart, S.relay, relayJob.running, S.platform, S.windowed, S.version], () => {
    const out = [];
    out.push(h("div", { class: "hero" }, h("h1", {}, "Settings"), h("p", { class: "sub" }, "Everything here can be changed back at any time.")));

    out.push(h("h2", { class: "section-title" }, "Connection"));
    out.push(h("div", { class: "card" },
      setting("Automatic connection method", "For every site, Bypass tries the simplest way that works and remembers it. There's nothing to choose.",
        h("span", { class: "tag" }, "Always on"), "Recommended"),
      setting("Tor fallback",
        S.tor_available ? "Use Tor as a last resort for sites nothing else reaches. Slower, and apps take longer to start. Off is recommended."
          : "Use Tor as a last resort for sites nothing else reaches. Needs the optional Tor component, which isn't installed.",
        S.tor_available ? toggle(p.tor, (v) => act("prefs", { tor: v }), { label: "Tor fallback" })
          : h("button", { class: "btn", onclick: () => act("open-link", { name: "tor" }) }, "Get Tor")),
      h("details", { class: "more" }, h("summary", {}, "How Bypass connects"),
        h("div", { class: "inner methods" },
          [["Direct", "If a site isn't blocked, the app connects to it normally."],
           ["Alternative connection", "If the network blocks a site by its name, Bypass sends the first message of the connection in a way the filter can't read. The connection itself stays encrypted end to end."],
           ["Local relay", "For a few sites the network intercepts (Ubisoft Connect), Bypass can relay the connection on this PC. This needs your permission to trust a certificate; see below."],
           ["Tor", "Optional, last resort: the connection goes through the Tor network."]]
            .map(([t, d], i) => h("div", { class: "method" }, h("span", { class: "num" }, i + 1), h("div", {}, h("b", {}, t), h("div", { class: "muted small" }, d))))))));

    out.push(h("h2", { class: "section-title" }, "Apps"));
    const apps = [setting("Remember recent apps", "Show the apps you started recently on the home screen.",
      toggle(p.remember_recent, (v) => act("prefs", { remember_recent: v }), { label: "Remember recent apps" }))];
    if (S.steam_autostart !== null) {
      apps.push(setting("Start Steam through Bypass when I sign in",
        "Steam's own \"start with Windows\" entry is set aside while this is on, and put back when you turn it off.",
        toggle(S.steam_autostart, (v) => act("steam-autostart", { on: v }), { label: "Start Steam through Bypass when I sign in" })));
    }
    out.push(h("div", { class: "card" }, apps));

    if (S.platform === "windows") {
      out.push(h("h2", { class: "section-title" }, "Windows"));
      out.push(h("div", { class: "card" },
        setting("Open Bypass when I sign in", "Opens this window when you sign in to Windows. Nothing is started until you press Start.",
          toggle(S.signin, (v) => act("signin", { on: v }), { label: "Open Bypass when I sign in" }))));

      const r = S.relay || { sites: [], status: "off" };
      const on = r.sites.length > 0 && r.status === "ok";
      out.push(h("h2", { class: "section-title" }, "Sites the network intercepts"));
      out.push(h("div", { class: "card" },
        setting("Ubisoft Connect fix (local relay)",
          on ? "On. Windows trusts Bypass's relay certificate only for: " + r.sites.join(", ") + "."
            : r.sites.length ? "Set up, but Windows doesn't trust the certificate yet, so it isn't working."
              : "Off. Turn this on only if Ubisoft Connect (or a game that uses it) can't connect.",
          relayJob.running ? h("span", { class: "row muted" }, h("span", { class: "spinner" }), "Waiting for Windows…")
            : h("button", { class: "btn", onclick: () => relayFlow(!on) }, on ? "Turn off" : r.sites.length ? "Set up again" : "Turn on"))));
    }

    out.push(h("h2", { class: "section-title" }, "Appearance"));
    out.push(h("div", { class: "card" }, setting("Theme", "Follow Windows, or always light or dark.",
      h("div", { class: "segmented", role: "group", "aria-label": "Theme" },
        [["system", "System"], ["light", "Light"], ["dark", "Dark"]].map(([v, l]) =>
          h("button", { "aria-pressed": p.theme === v ? "true" : "false", onclick: () => { applyTheme(v); act("prefs", { theme: v }); } }, l))))));

    out.push(h("h2", { class: "section-title" }, "About"));
    out.push(h("div", { class: "card" }, setting("Bypass " + S.version,
      "Closing Bypass stops the apps it started and puts every changed setting back.",
      h("button", { class: "btn", onclick: quitApp }, "Close Bypass"))));
    return out;
  });
}

async function relayFlow(turnOn) {
  if (!turnOn) {
    const ok = await modal({ title: "Turn off the local relay?", confirm: "Turn off",
      body: h("p", { class: "muted" }, "Bypass removes its relay certificate from Windows. Windows may ask you to confirm. Ubisoft Connect won't connect on this network afterwards.") });
    if (ok) act("relay", { on: false });
    return;
  }
  const ok = await modal({
    title: "Turn on the local relay for Ubisoft Connect?", confirm: "Continue",
    body: h("div", {},
      h("p", { class: "muted" }, "This network intercepts Ubisoft Connect's secure connection, so Ubisoft refuses it. The relay fixes that on this PC:"),
      h("ul", {},
        h("li", {}, "Bypass creates a security certificate on this PC. It never leaves this PC."),
        h("li", {}, "Windows will ask whether to trust it. Click Yes. It's limited so it can only vouch for Ubisoft's connection server (dmx.upc.ubisoft.com), never for other sites."),
        h("li", {}, "Bypass checks Ubisoft's real certificate itself, so the connection is still verified."),
        h("li", {}, "While it's on, Bypass can see Ubisoft Connect's traffic to that one server. It stays on this PC."),
        h("li", {}, "Turn it off any time here; that removes the certificate."))),
  });
  if (ok) act("relay", { on: true });
}

async function quitApp() {
  const running = S.sessions.filter((s) => s.phase !== "done");
  if (running.length) {
    const ok = await modal({ title: "Close Bypass?", confirm: "Stop apps and close",
      body: h("p", { class: "muted" }, "These apps are still running through Bypass and will be asked to close: " + running.map((s) => s.name).join(", ") + ".") });
    if (!ok) return;
  }
  ui.quitting = true;
  await act("quit", { stop_sessions: true });
  window.close();
}

// ------------------------------------------------------------------ Diagnostics
function renderDiag() {
  const j = S.jobs;
  const checksList = (j.checks.result || []);
  $("diag-dot").hidden = !(S.leftover_proxy || checksList.some((c) => c.state === "error"));
  region("view-diag", [j.checks, j.test, j.report, S.leftover_proxy, S.activity, ui.open.has("testlog"), S.platform], () => {
    const out = [h("div", { class: "hero" }, h("h1", {}, "Diagnostics"), h("p", { class: "sub" }, "Check that everything works, and fix what doesn't."))];

    const items = checksList.map((c) => h("li", {}, stateIcon(c.state),
      h("div", { class: "grow" }, h("div", { class: "t" }, c.title), h("div", { class: "x" }, c.text),
        c.fix ? h("div", { class: "fix" }, h("button", { class: "btn", onclick: () => fixAction(c.fix) }, c.fix_label)) : null,
        c.details ? h("details", { class: "more" }, h("summary", {}, "Details"), h("div", { class: "inner mono muted" }, c.details)) : null)));
    out.push(h("div", { class: "card" },
      h("div", { class: "row" }, h("div", { class: "grow" }, h("h2", {}, "This PC"),
        h("p", { class: "lead" }, "Whether Bypass is set up correctly and anything needs attention.")),
        h("button", { class: "btn", disabled: j.checks.running, onclick: () => act("checks") },
          j.checks.running ? h("span", { class: "spinner" }) : null, j.checks.running ? "Checking…" : "Check again")),
      j.checks.error ? h("p", { class: "x" }, "The checks failed: " + j.checks.error) : null,
      items.length ? h("ul", { class: "checks" }, items) : h("p", { class: "empty" }, j.checks.running ? "Checking…" : "Not checked yet.")));

    const t = j.test.result;
    out.push(h("div", { class: "card" },
      h("div", { class: "row" }, h("div", { class: "grow" }, h("h2", {}, "Connection test"),
        h("p", { class: "lead" }, "Connects to a few sites through Bypass, as an app would, and checks each site's real certificate.")),
        h("button", { class: "btn primary", disabled: j.test.running, onclick: () => act("test") },
          j.test.running ? h("span", { class: "spinner" }) : null, j.test.running ? "Testing…" : "Test connection")),
      t ? h("ul", { class: "checks" }, t.sites.map((r) => h("li", {}, stateIcon(r.ok ? "ok" : "error"),
        h("div", { class: "grow" }, h("div", { class: "t" }, r.label, h("span", { class: "muted small" }, "  " + r.host)),
          h("div", { class: "x" }, r.text), r.details ? h("div", { class: "x mono" }, r.details) : null)))) : null,
      j.test.error ? h("p", { class: "x" }, "The test couldn't run: " + j.test.error) : null,
      t && t.log && t.log.length ? h("details", { class: "more", ...(ui.open.has("testlog") ? { open: true } : {}),
        ontoggle: (e) => { e.target.open ? ui.open.add("testlog") : ui.open.delete("testlog"); } },
        h("summary", {}, "Technical log"), h("div", { class: "log" }, t.log.join("\n"))) : null));

    if (S.platform === "windows") {
      out.push(h("div", { class: "card" }, h("div", { class: "row" },
        h("div", { class: "grow" }, h("h2", {}, "Windows proxy setting"),
          h("p", { class: "lead" }, S.leftover_proxy
            ? "An earlier session didn't put your setting back. Restore it now."
            : "Nothing to restore: Bypass hasn't left anything changed.")),
        h("button", { class: S.leftover_proxy ? "btn primary" : "btn", disabled: !S.leftover_proxy, onclick: () => act("restore-proxy") },
          "Restore Windows proxy settings"))));
    }

    const rep = j.report.result;
    out.push(h("div", { class: "card" },
      h("div", { class: "row" }, h("div", { class: "grow" }, h("h2", {}, "Diagnostic report"),
        h("p", { class: "lead" }, "A zip file with Bypass's recent logs and settings, for whoever helps you. Your user name, account IDs, e-mail addresses, passwords and login tokens are removed, and certificate keys are never included. Bypass doesn't send it anywhere.")),
        h("button", { class: "btn", disabled: j.report.running, onclick: () => act("report") },
          j.report.running ? h("span", { class: "spinner" }) : null, j.report.running ? "Creating…" : "Create report")),
      rep ? h("div", { class: "banner", style: "margin:14px 0 0" }, stateIcon("ok"),
        h("p", {}, "Saved ", h("b", {}, rep.name), " in ", rep.folder),
        h("button", { class: "btn", onclick: () => act("reveal", { path: rep.path }) }, "Show in folder")) : null,
      j.report.error ? h("p", { class: "x" }, "The report couldn't be created: " + j.report.error) : null));

    const acts = S.activity.slice().reverse();
    out.push(h("div", { class: "card" }, h("h2", {}, "Activity"),
      acts.length ? h("ul", { class: "activity" }, acts.map((a) => h("li", {}, h("time", {}, fmtTime(a.t)), h("span", { class: a.level }, a.text))))
        : h("p", { class: "empty" }, "Nothing yet. Started and stopped apps appear here.")));
    return out;
  });
}

function fixAction(fix) {
  if (fix === "restore_proxy") act("restore-proxy").then(() => act("checks"));
  else if (fix === "link_tor") act("open-link", { name: "tor" });
  else if (fix === "relay_repair") relayFlow(true);
  else if (fix === "steam_autostart") act("steam-autostart", { on: true }).then(() => act("checks"));
}

// ------------------------------------------------------------------ first-run setup
function renderSetup() {
  const el = $("setup");
  if (S.prefs.first_run_done || ui.setupDone) { el.hidden = true; return; }
  el.hidden = false;
  const step = ui.setupStep;
  const j = S.jobs;
  region("setup", [step, step === 1 ? j.checks : 0, step === 2 ? j.test : 0], () => {
    const bar = h("div", { class: "steps" }, [0, 1, 2, 3].map((i) => h("span", { class: i <= step ? "on" : "" })));
    const next = (n) => { ui.setupStep = n; if (n === 1 && !j.checks.result && !j.checks.running) act("checks"); renderAll(); };
    let body;
    if (step === 0) {
      body = [h("img", { class: "welcome-mark", src: "icon.svg", alt: "" }),
        h("h1", {}, "Welcome to Bypass"),
        h("p", { class: "lead" }, "Some networks block apps like Steam or Roblox. Bypass runs the apps you choose through a connection that works, without a VPN."),
        h("ul", { class: "points" },
          h("li", {}, icon("shield"), h("div", {}, h("b", {}, "Only the apps you start. "), h("span", { class: "muted" }, "Other apps are left alone, unless an app needs the Windows proxy setting; then Bypass asks you first."))),
          h("li", {}, icon("spark"), h("div", {}, h("b", {}, "Automatic. "), h("span", { class: "muted" }, "Bypass finds a way that works for each site. Sites that aren't blocked connect normally."))),
          h("li", {}, icon("check"), h("div", {}, h("b", {}, "Undone when you stop. "), h("span", { class: "muted" }, "Anything Bypass changes is put back when you press Stop or close Bypass.")))),
        h("div", { class: "actions" }, h("span"), h("button", { class: "btn primary big", onclick: () => next(1) }, "Get started"))];
    } else if (step === 1) {
      const list = j.checks.result || [];
      const bad = list.filter((c) => c.state === "error");
      body = [h("h1", {}, "Checking your PC"),
        h("p", { class: "lead" }, "Bypass needs nothing else installed. These checks make sure it can work here."),
        list.length ? h("ul", { class: "checks" }, list.map((c) => h("li", {}, stateIcon(c.state),
          h("div", { class: "grow" }, h("div", { class: "t" }, c.title), h("div", { class: "x" }, c.text),
            c.fix && c.state !== "info" ? h("div", { class: "fix" }, h("button", { class: "btn", onclick: () => fixAction(c.fix) }, c.fix_label)) : null))))
          : h("div", { class: "row muted", style: "margin-top:24px" }, h("span", { class: "spinner" }), "Checking…"),
        h("div", { class: "actions" }, h("button", { class: "btn ghost", onclick: () => next(0) }, "Back"),
          h("button", { class: "btn primary big", disabled: j.checks.running, onclick: () => next(2) }, bad.length ? "Continue anyway" : "Continue"))];
    } else if (step === 2) {
      const t = j.test.result;
      body = [h("h1", {}, "Test the connection"),
        h("p", { class: "lead" }, "Bypass connects to Steam, Roblox and an ordinary website, as an app would. This takes a few seconds."),
        t ? h("ul", { class: "checks" }, t.sites.map((r) => h("li", {}, stateIcon(r.ok ? "ok" : "error"),
          h("div", { class: "grow" }, h("div", { class: "t" }, r.label), h("div", { class: "x" }, r.text)))))
          : j.test.running ? h("div", { class: "row muted", style: "margin-top:24px" }, h("span", { class: "spinner" }), "Testing…") : null,
        h("div", { class: "actions" }, h("button", { class: "btn ghost", onclick: () => next(1) }, "Back"),
          h("div", { class: "row" },
            !t ? h("button", { class: "btn", disabled: j.test.running, onclick: () => next(3) }, "Skip") : null,
            t ? h("button", { class: "btn primary big", onclick: () => next(3) }, "Continue")
              : h("button", { class: "btn primary big", disabled: j.test.running, onclick: () => act("test") }, "Run test")))];
    } else {
      body = [h("h1", {}, "You're ready"),
        h("p", { class: "lead" }, "Choose an app on the home screen and press Start. Bypass shows whether it's connected. Press Stop when you're done."),
        h("p", { class: "muted", style: "margin-top:12px" }, "If something doesn't work, Diagnostics has a connection test and a report you can share."),
        h("div", { class: "actions" }, h("button", { class: "btn ghost", onclick: () => next(2) }, "Back"),
          h("button", { class: "btn primary big", onclick: () => { ui.setupDone = true; act("prefs", { first_run_done: true }); renderAll(); } }, "Open Bypass"))];
    }
    return h("div", { class: "setup-inner" }, bar, body);
  });
}

// ------------------------------------------------------------------ frame
const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");
function applyTheme(t) {
  if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
  else document.documentElement.removeAttribute("data-theme");
  // The app window's title bar takes this colour, so it matches the page in both themes.
  const dark = t === "dark" || (t !== "light" && darkQuery.matches);
  $("theme-color").setAttribute("content", dark ? "#1f1f1f" : "#f3f3f3");
}
darkQuery.addEventListener("change", () => S && applyTheme(S.prefs.theme));

function show(view) {
  ui.view = view;
  for (const b of document.querySelectorAll(".tab")) b.setAttribute("aria-current", b.dataset.view === view ? "page" : "false");
  for (const v of ["home", "settings", "diag"]) $("view-" + v).hidden = v !== view;
  if (view === "diag" && !S.jobs.checks.result && !S.jobs.checks.running) act("checks");
  window.scrollTo(0, 0);
}

function renderAll() {
  if (!S) return;
  applyTheme(S.prefs.theme);
  renderSetup();
  renderBanner();
  renderSessions();
  renderLauncher();
  renderSettings();
  renderDiag();
}

let lastBrowse = null;
function handleBrowse() {
  const j = S.jobs.browse;
  if (j.running || !j.finished || j.finished === lastBrowse) return;
  lastBrowse = j.finished;
  if (!ui.browsing) return;
  ui.browsing = false;
  const r = j.result || {};
  if (r.unavailable) {
    const input = h("input", { class: "input", placeholder: "/path/to/program", spellcheck: "false" });
    modal({ title: "Choose a program", confirm: "Choose", body: h("p", { class: "muted" }, "Type the full path of the program."),
      extra: { el: h("div", { class: "field", style: "margin-top:12px" }, input), value: () => input.value.trim() } })
      .then((path) => path && api("describe", { path }).then((d) => d.error ? toast(d.error, "error")
        : selectApp({ id: "custom", name: d.name, path, scope: d.scope, scope_text: d.scope_text })));
  } else if (r.error) toast(r.error, "error");
  else if (r.path) selectApp({ id: "custom", name: r.name, path: r.path, scope: r.scope, scope_text: r.scope_text });
  ui.lastSig["home-launcher"] = null;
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

document.addEventListener("DOMContentLoaded", () => {
  for (const b of document.querySelectorAll(".tab")) b.addEventListener("click", () => show(b.dataset.view));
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

// Closing the window closes Bypass, which stops the apps it started: say so first.
window.addEventListener("beforeunload", (e) => {
  if (!ui.quitting && S && S.windowed && S.sessions.some((s) => s.phase !== "done")) {
    e.preventDefault();
    e.returnValue = "";
  }
});
