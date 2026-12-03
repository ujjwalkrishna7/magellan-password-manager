// Magellan toolbar popup. Talks only to the background worker, which talks to the app.
// Secret values never reach this page: item views show them masked, and copying is done by the app
// itself (history-excluded, auto-cleared clipboard). Fills go to the page through the background,
// which re-checks the tab's origin.

const $ = (id) => document.getElementById(id);
const send = (m) =>
  new Promise((r) =>
    chrome.runtime.sendMessage(m, (x) => {
      void chrome.runtime.lastError;
      r(x || { t: "error", message: "No response" });
    }),
  );

let tab = null;
let tabUrl = null;
let status = null;
let view = "site";

// ------------------------------------------------------------------------------- small UI helpers
const SVG = {
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><rect x="8" y="8" width="12" height="12"/><path d="M16 8V4H4v12h4"/></svg>',
  user: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><circle cx="12" cy="8" r="4"/><path d="M4 21c1-4 4.5-6 8-6s7 2 8 6"/></svg>',
  key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M15 8l2 2"/></svg>',
  clock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
  open: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><path d="M14 4h6v6M20 4l-9 9M18 14v6H4V6h6"/></svg>',
  lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="square"><path d="M7 11V8a5 5 0 0 1 10 0v3"/><rect x="5" y="11" width="14" height="10"/></svg>',
  plug: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="square"><path d="M9 2v6M15 2v6M6 8h12v4a6 6 0 0 1-12 0z M12 18v4"/></svg>',
  search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="square"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  card: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><rect x="3" y="5" width="18" height="14"/><path d="M3 10h18M7 15h4"/></svg>',
  note: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><path d="M5 3h10l4 4v14H5z"/><path d="M9 11h6M9 15h6"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="square"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/></svg>',
  x: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="square"><path d="M6 6l12 12M18 6 6 18"/></svg>',
};
function h(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = text;
  return n;
}
function svgEl(name) {
  const t = document.createElement("template");
  t.innerHTML = SVG[name]; // static markup only, never data
  return t.content.firstChild;
}
function iconBtn(name, title, onClick) {
  const b = h("button");
  b.type = "button";
  b.title = title;
  b.setAttribute("aria-label", title);
  b.append(svgEl(name));
  b.addEventListener("click", (e) => {
    e.stopPropagation();
    onClick(b);
  });
  return b;
}
let toastTimer = null;
function toast(text, err) {
  const t = $("toast");
  t.textContent = text;
  t.className = "toast" + (err ? " err" : "");
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), 2600);
}
function flashDone(b, label) {
  const old = b.innerHTML;
  b.classList.add("done");
  if (label) b.textContent = label;
  setTimeout(() => {
    b.classList.remove("done");
    if (label) b.innerHTML = old;
  }, 1100);
}
function empty(box, tone, icon, title, text) {
  const d = h("div", "empty " + (tone || ""));
  const sig = h("div", "sig");
  sig.append(svgEl(icon));
  const t = h("div");
  t.append(h("b", "", title), document.createTextNode(text));
  d.append(sig, t);
  box.append(d);
}
function loading(box, text) {
  box.textContent = "";
  const d = h("div", "loading");
  d.append(h("span", "spin"), h("span", "", text));
  box.append(d);
}

// Same hash, tone and pattern as the desktop app, so an item looks the same in both places.
function avatar(name, kind, host) {
  let hh = 5381;
  for (const b of new TextEncoder().encode(name || "?")) hh = (Math.imul(hh, 33) ^ b) >>> 0;
  const tone = [4, 8, 12, 16][hh % 4];
  const pattern = Math.floor(hh / 4) % 4;
  const av = h("div", "av" + (pattern ? " p" + pattern : ""));
  av.style.background = `color-mix(in srgb, var(--text) ${tone}%, var(--surface))`;
  if (kind === "card") av.append(svgEl("card"));
  else if (kind === "identity") av.append(svgEl("user"));
  else if (kind === "note") av.append(svgEl("note"));
  else {
    av.textContent = ([...(name || "?")][0] || "?").toUpperCase();
    if (host) {
      // The browser's own favicon cache: no network request, nothing leaves the machine.
      const img = h("img");
      img.alt = "";
      img.src = favicon("https://" + host);
      img.addEventListener("error", () => img.remove());
      av.append(img);
    }
  }
  return av;
}
function favicon(pageUrl) {
  const u = new URL(chrome.runtime.getURL("/_favicon/"));
  u.searchParams.set("pageUrl", pageUrl);
  u.searchParams.set("size", "32");
  return u.toString();
}
function hostOf(url) {
  try {
    return new URL(url).hostname;
  } catch (_) {
    return "";
  }
}
function fillable(url) {
  try {
    const u = new URL(url);
    return u.protocol === "https:" || (u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname));
  } catch (_) {
    return false;
  }
}

// ------------------------------------------------------------------------------- copy / fill
async function copyField(id, field, label, btn) {
  const r = await send({ type: "copy", id, field });
  if (r.t === "queued") {
    if (btn) flashDone(btn);
    toast(`${label} copied - cleared automatically`);
  } else toast(r.code === "reprompt" ? "Needs your master password: open Magellan" : r.message || "Could not copy", true);
}
async function fillLogin(id) {
  const r = await send({ type: "fill", id, tabId: tab.id });
  if (r.t === "filled") return window.close();
  toast(r.code === "reprompt" ? "Needs your master password: open Magellan" : r.message || "Could not fill", true);
}
async function fillOther(kind, id) {
  const r = await send({ type: kind === "card" ? "fill-card" : "fill-identity", id, tabId: tab.id });
  if (r.t === "filled") return window.close();
  toast(r.code === "reprompt" ? "Needs your master password: open Magellan" : r.message || "Could not fill", true);
}

// ------------------------------------------------------------------------------- status and gate
function setChip(text, cls) {
  const s = $("state");
  s.textContent = text;
  s.className = "chip " + (cls || "");
}
function showUpdate(st) {
  const stale = st && st.t === "status" && st.ext_update === true;
  $("update").hidden = !stale;
  if (stale) $("update-text").textContent = `Running v${chrome.runtime.getManifest().version}; the app has a newer one. Reloading takes a second.`;
}
function gate(kind) {
  const g = $("gate");
  if (!kind) {
    g.hidden = true;
    return;
  }
  const locked = kind === "locked";
  g.className = "view gate " + (locked ? "warn" : "bad");
  $("gate-icon").textContent = "";
  $("gate-icon").append(svgEl(locked ? "lock" : "plug"));
  $("gate-title").textContent = locked ? "Your vault is locked" : "Magellan isn't running";
  $("gate-text").textContent = locked ? "Unlock Magellan to fill logins and browse your vault. This window updates by itself." : status && status.message && /not installed/.test(status.message) ? status.message : "Start the Magellan app to use your vault. Autofill works while it runs, even from the tray.";
  $("gate-btn").textContent = locked ? "Unlock Magellan" : "Start Magellan";
  g.hidden = false;
}
let waiting = null;
function waitForUnlock() {
  $("gate-wait").hidden = false;
  clearInterval(waiting);
  const until = Date.now() + 120000;
  waiting = setInterval(async () => {
    if (Date.now() > until) return clearInterval(waiting);
    const st = await send({ type: "status" });
    if (st.t === "status" && !st.locked) {
      clearInterval(waiting);
      $("gate-wait").hidden = true;
      await refreshStatus();
      show(view);
    }
  }, 1200);
}
$("gate-btn").addEventListener("click", () => {
  send({ type: "show-app" });
  waitForUnlock();
});

async function refreshStatus() {
  status = await send({ type: "status" });
  showUpdate(status);
  if (status.t !== "status") setChip("Offline", "bad");
  else if (status.locked) setChip("Locked", "warn");
  else setChip("Unlocked", "ok");
  $("lock").hidden = !(status.t === "status" && !status.locked);
  return status;
}
const ready = () => status && status.t === "status" && !status.locked;

// ------------------------------------------------------------------------------- views
const VIEWS = ["site", "vault", "gen", "settings"];
function show(name) {
  view = name;
  const needsVault = name === "site" || name === "vault" || name === "item";
  const needsApp = name === "gen";
  const tabName = name === "item" ? "vault" : name;
  document.querySelectorAll(".tabs button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.view === tabName)));
  document.querySelector(".tabs .ink").style.transform = `translateX(${VIEWS.indexOf(tabName) * 100}%)`;
  for (const v of ["site", "vault", "item", "gen", "settings"]) $("v-" + v).hidden = true;
  const offline = !status || status.t !== "status";
  if ((needsVault && !ready()) || (needsApp && offline)) {
    gate(offline ? "offline" : "locked");
    return;
  }
  gate(null);
  $("v-" + name).hidden = false;
  if (name === "site") renderSite();
  if (name === "vault") renderVault();
  if (name === "gen") regen();
  if (name === "settings") renderSettings();
  try { chrome.storage.local.set({ lastView: name === "item" ? "vault" : name }); } catch (_) {}
}
document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));

// ---- site
async function renderSite() {
  const box = $("site-list");
  const host = tabUrl ? hostOf(tabUrl) : "";
  $("site-host").textContent = host || "This page";
  const fav = $("site-fav");
  if (tabUrl && fillable(tabUrl)) {
    fav.src = favicon(tabUrl);
    fav.hidden = false;
  } else fav.hidden = true;
  if (!tabUrl || !fillable(tabUrl)) {
    $("site-sub").textContent = "";
    box.textContent = "";
    empty(box, "", "shield", "Magellan can't fill this page", " Autofill works on secure (https) sites and on localhost.");
    $("quick").hidden = true;
    return;
  }
  loading(box, "Looking for logins...");
  const q = await send({ type: "query", tabId: tab.id });
  box.textContent = "";
  const items = q.t === "matches" ? q.items : [];
  $("site-sub").textContent = items.length ? `${items.length} login${items.length === 1 ? "" : "s"}` : "No saved logins";
  if (q.t === "error") empty(box, "bad", "plug", "Could not load logins", " " + (q.message || ""));
  else if (!items.length) empty(box, "", "search", "No login saved for this site", " Sign in and Magellan offers to save it, or press Vault to search.");
  for (const it of items) box.append(loginRow(it, host));
  setKeyboardList(box);
  renderQuick();
}
function loginRow(it, host) {
  const r = h("div", "row" + (it.reprompt ? " dim" : ""));
  r.tabIndex = 0;
  r.setAttribute("role", "button");
  const t = h("div", "t");
  const b = h("b", "", it.name);
  if (it.favorite) b.append(h("span", "star", "★"));
  if (it.recent) b.append(h("span", "tagl v", "Last used"));
  if (it.reprompt) b.append(h("span", "tagl", "Locked"));
  t.append(b, h("span", "", it.reprompt ? "Needs your master password: use the app" : it.username || "(no username)"));
  const acts = h("div", "acts");
  if (!it.reprompt) {
    if (it.username) acts.append(iconBtn("user", "Copy username", (btn) => copyField(it.id, "username", "Username", btn)));
    acts.append(iconBtn("key", "Copy password", (btn) => copyField(it.id, "password", "Password", btn)));
    if (it.has_totp) acts.append(iconBtn("clock", "Copy verification code", (btn) => copyField(it.id, "totp", "Code", btn)));
    const go = h("button", "go", "Fill");
    go.type = "button";
    go.addEventListener("click", (e) => { e.stopPropagation(); fillLogin(it.id); });
    acts.append(go);
  }
  r.append(avatar(it.name, "login", host), t, acts);
  r.addEventListener("click", () => (it.reprompt ? openItem(it.id) : fillLogin(it.id)));
  r.addEventListener("keydown", (e) => { if (e.key === "Enter") r.click(); if (e.key === "ArrowRight") openItem(it.id); });
  r.title = it.reprompt ? "Open details" : "Fill this login (→ for details)";
  return r;
}
async function renderQuick() {
  const r = await send({ type: "list", query: "", kinds: ["card", "identity"] });
  const box = $("quick-list");
  box.textContent = "";
  const items = r.t === "items" ? r.items.filter((i) => !i.reprompt).slice(0, 6) : [];
  $("quick").hidden = !items.length;
  for (const it of items) {
    const row = h("div", "row");
    row.tabIndex = 0;
    const t = h("div", "t");
    t.append(h("b", "", it.name), h("span", "", it.sub));
    const acts = h("div", "acts");
    const go = h("button", "go", "Fill");
    go.type = "button";
    acts.append(go);
    row.append(avatar(it.name, it.kind), t, acts);
    const run = () => fillOther(it.kind, it.id);
    row.addEventListener("click", run);
    row.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
    box.append(row);
  }
}

// ---- vault
let kind = "";
let searchTimer = null;
let listSeq = 0;
async function renderVault() {
  const box = $("vault-list");
  const seq = ++listSeq;
  if (!box.childElementCount) loading(box, "Opening vault...");
  const r = await send({ type: "list", query: $("q").value.trim(), kinds: kind ? [kind] : [] });
  if (seq !== listSeq) return;
  box.textContent = "";
  if (r.t !== "items") return empty(box, "bad", "plug", "Could not load the vault", " " + (r.message || ""));
  if (!r.items.length) empty(box, "", "search", $("q").value.trim() ? "Nothing matches" : "Nothing here yet", $("q").value.trim() ? " Try another word." : " Items you add in Magellan show up here.");
  for (const it of r.items) {
    const row = h("div", "row" + (it.reprompt ? " dim" : ""));
    row.tabIndex = 0;
    const t = h("div", "t");
    const b = h("b", "", it.name);
    if (it.favorite) b.append(h("span", "star", "★"));
    if (it.reprompt) b.append(h("span", "tagl", "Locked"));
    t.append(b, h("span", "", it.sub || ""));
    row.append(avatar(it.name, it.kind, it.host), t);
    row.addEventListener("click", () => openItem(it.id));
    row.addEventListener("keydown", (e) => { if (e.key === "Enter") openItem(it.id); });
    box.append(row);
  }
  if (r.truncated) box.append(h("div", "micro more", "Showing the first " + r.items.length + " - search to narrow"));
  setKeyboardList(box);
}
$("q").addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(renderVault, 120);
});
$("q").addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown") {
    e.preventDefault();
    const first = $("vault-list").querySelector(".row");
    if (first) first.focus();
  }
  if (e.key === "Enter") {
    const first = $("vault-list").querySelector(".row");
    if (first) first.click();
  }
});
document.querySelectorAll(".chipf").forEach((c) =>
  c.addEventListener("click", () => {
    kind = c.dataset.kind;
    document.querySelectorAll(".chipf").forEach((x) => x.setAttribute("aria-checked", String(x === c)));
    renderVault();
  }),
);

// ---- item
let totpTimer = null;
async function openItem(id) {
  show("item");
  const box = $("item");
  loading(box, "Opening...");
  const r = await send({ type: "item", id });
  box.textContent = "";
  if (r.t !== "item_detail") return empty(box, "bad", "plug", "Could not open this item", " " + (r.message || ""));
  const it = r.item;
  const head = h("div", "ih");
  const t = h("div", "t");
  t.append(h("b", "", it.name), h("span", "", { login: "Login", card: "Card", identity: "Identity", note: "Secure note" }[it.kind] + (it.host ? " · " + it.host : "")));
  head.append(avatar(it.name, it.kind, it.host), t);
  box.append(head);
  if (it.reprompt) {
    const w = h("div", "reprompt");
    w.append(svgEl("lock"), h("span", "", "This item asks for your master password. Open it in Magellan to see, copy or fill it."));
    box.append(w);
  }
  const fields = h("div", "fields");
  if (r.has_totp && !it.reprompt) fields.append(totpField(it.id));
  for (const f of r.fields) {
    const row = h("div", "f" + (f.secret ? " secret" : ""));
    const fv = h("div", "fv");
    fv.append(h("span", "micro", f.label), h("span", "", f.value));
    row.append(fv);
    if (f.copy) row.append(Object.assign(iconBtn("copy", "Copy " + f.label.toLowerCase(), (btn) => copyField(it.id, f.key, f.label, btn)), { className: "icon copy" }));
    fields.append(row);
  }
  if (fields.childElementCount) box.append(fields);
  if (r.urls && r.urls.length) {
    box.append(Object.assign(h("div", "label micro"), { innerHTML: "<span>Websites</span>" }));
    const urls = h("div", "urls");
    for (const u of r.urls) {
      const row = h("div", "url");
      row.append(h("span", "", u), Object.assign(iconBtn("open", "Open in a new tab", () => openUrl(u)), { className: "icon" }));
      urls.append(row);
    }
    box.append(urls);
  }
  const acts = h("div", "iacts");
  if (!it.reprompt && tabUrl && fillable(tabUrl)) {
    if (it.kind === "login") acts.append(actBtn("Fill this page", true, () => fillLogin(it.id)));
    if (it.kind === "card" || it.kind === "identity") acts.append(actBtn("Fill this page", true, () => fillOther(it.kind, it.id)));
  }
  acts.append(actBtn("Edit in Magellan", false, () => send({ type: "show-app" })));
  box.append(acts);
}
function actBtn(label, primary, run) {
  const b = h("button", primary ? "primary" : "", label);
  b.type = "button";
  b.addEventListener("click", run);
  return b;
}
function openUrl(u) {
  // Only web addresses the app already normalised (http/https, no user:password@ part).
  try {
    const x = new URL(u);
    if (x.protocol === "https:" || x.protocol === "http:") chrome.tabs.create({ url: x.toString() });
  } catch (_) {}
}
function totpField(id) {
  const row = h("div", "f totp");
  const fv = h("div", "fv");
  const code = h("span", "code", "••• •••");
  fv.append(h("span", "micro", "Verification code"), code);
  const ns = "http://www.w3.org/2000/svg";
  const ring = document.createElementNS(ns, "svg");
  ring.setAttribute("viewBox", "0 0 26 26");
  ring.setAttribute("class", "ringt");
  const C = 2 * Math.PI * 10;
  for (const cls of ["bg", "fg"]) {
    const c = document.createElementNS(ns, "circle");
    c.setAttribute("cx", "13");
    c.setAttribute("cy", "13");
    c.setAttribute("r", "10");
    c.setAttribute("class", cls);
    if (cls === "fg") c.setAttribute("stroke-dasharray", String(C));
    ring.append(c);
  }
  const fg = ring.lastChild;
  row.append(fv, ring, Object.assign(iconBtn("copy", "Copy code", (btn) => copyField(id, "totp", "Code", btn)), { className: "icon copy" }));
  let left = 0, period = 30;
  const paint = () => {
    fg.setAttribute("stroke-dashoffset", String(C * (1 - left / period)));
    ring.classList.toggle("low", left <= 5);
    code.classList.toggle("low", left <= 5);
  };
  const fetchCode = async () => {
    const r = await send({ type: "totp", id });
    if (r.t !== "totp") return (code.textContent = "unavailable");
    code.textContent = r.code.length === 6 ? r.code.slice(0, 3) + " " + r.code.slice(3) : r.code;
    left = r.remaining;
    period = r.period || 30;
    paint();
  };
  clearInterval(totpTimer);
  fetchCode();
  totpTimer = setInterval(() => {
    if (!row.isConnected) return clearInterval(totpTimer);
    left -= 1;
    if (left <= 0) fetchCode();
    else paint();
  }, 1000);
  return row;
}
$("back").addEventListener("click", () => show("vault"));

// ---- generator
const LEVELS = [
  ["Very weak", "var(--danger)"],
  ["Weak", "color-mix(in srgb, var(--danger) 50%, var(--warn))"],
  ["Fair", "var(--warn)"],
  ["Good", "var(--text)"],
  ["Excellent", "var(--venom)"],
];
const CELLS = 24;
const meterEl = document.querySelector(".meter");
for (let i = 0; i < CELLS; i++) {
  const c = h("i");
  c.style.transitionDelay = `${i * 10}ms`;
  meterEl.append(c);
}
let gen = { passphrase: false, length: 20, uppercase: true, digits: true, symbols: true, avoidAmbiguous: false, words: 6, capitalize: true, number: true, separator: "-" };
let current = "";
function genFromUi() {
  gen = {
    passphrase: document.querySelector('.seg [aria-checked="true"]').dataset.mode === "passphrase",
    length: Number($("len").value),
    uppercase: $("up").checked,
    digits: $("dig").checked,
    symbols: $("sym").checked,
    avoidAmbiguous: $("amb").checked,
    words: Number($("words").value),
    capitalize: $("cap").checked,
    number: $("num").checked,
    separator: $("sepv").value,
  };
  chrome.storage.local.set({ gen });
}
function uiFromGen() {
  document.querySelectorAll(".seg button").forEach((b) => b.setAttribute("aria-checked", String((b.dataset.mode === "passphrase") === !!gen.passphrase)));
  $("len").value = gen.length;
  $("lenv").textContent = gen.length;
  $("up").checked = gen.uppercase !== false;
  $("dig").checked = gen.digits !== false;
  $("sym").checked = gen.symbols !== false;
  $("amb").checked = !!gen.avoidAmbiguous;
  $("words").value = gen.words;
  $("wordsv").textContent = gen.words;
  $("cap").checked = gen.capitalize !== false;
  $("num").checked = gen.number !== false;
  $("sepv").value = gen.separator || "-";
  $("opts-pw").hidden = !!gen.passphrase;
  $("opts-pp").hidden = !gen.passphrase;
}
function paintPassword(pw) {
  const out = $("out");
  out.textContent = "";
  for (const ch of pw) out.append(h("span", /[0-9]/.test(ch) ? "d" : /[^A-Za-z0-9\s]/.test(ch) ? "s" : "", ch));
  out.classList.remove("flash");
  void out.offsetWidth;
  out.classList.add("flash");
}
function paintStrength(bits, has) {
  const lvl = bits < 40 ? 0 : bits < 60 ? 1 : bits < 80 ? 2 : bits < 100 ? 3 : 4;
  const colour = LEVELS[lvl][1];
  meterEl.style.setProperty("--meter", colour);
  $("strength").style.setProperty("--meter", colour);
  const lit = has ? Math.round(((lvl + 1) / 5) * CELLS) : 0;
  [...meterEl.children].forEach((el, i) => el.classList.toggle("on", i < lit));
  $("strength").textContent = has ? LEVELS[lvl][0] : " ";
  $("bits").textContent = has ? `${Math.round(bits)} bits` : "";
}
let genSeq = 0;
async function regen() {
  const seq = ++genSeq;
  const g = await send({ type: "generate", options: gen });
  if (seq !== genSeq) return;
  current = g.t === "generated" ? g.password : "";
  if (current) paintPassword(current);
  else $("out").textContent = g.message || "Could not generate";
  paintStrength(g.bits || 0, !!current);
}
document.querySelectorAll(".seg button").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll(".seg button").forEach((x) => x.setAttribute("aria-checked", String(x === b)));
    genFromUi();
    uiFromGen();
    regen();
  }),
);
for (const id of ["up", "dig", "sym", "amb", "cap", "num", "sepv"]) $(id).addEventListener("change", () => { genFromUi(); regen(); });
$("len").addEventListener("input", () => { $("lenv").textContent = $("len").value; genFromUi(); regen(); });
$("words").addEventListener("input", () => { $("wordsv").textContent = $("words").value; genFromUi(); regen(); });
$("regen").addEventListener("click", regen);
$("copy").addEventListener("click", async () => {
  if (!current) return;
  const r = await send({ type: "copy-text", text: current });
  if (r.t === "queued") {
    flashDone($("copy"), "Copied");
    toast("Password copied - cleared automatically");
  } else toast(r.message || "Could not copy", true);
});
$("fillgen").addEventListener("click", async () => {
  if (!current || !tab) return;
  const r = await send({ type: "fill-generated", tabId: tab.id, password: current });
  if (r.t === "filled") {
    await send({ type: "copy-text", text: current }); // keep a copy until the login is saved
    flashDone($("fillgen"), "Filled");
    toast("Filled and copied. Magellan offers to save it when you submit.");
  } else toast(r.message || "Could not fill", true);
});

// ---- settings
const PREFS = [
  ["inlineMenu", "Magellan button in fields", "Shows the Magellan button in login, card and address fields."],
  ["autoOpen", "Suggest when you click a login field", "Opens the list of logins when you click or tab into a field."],
  ["offerSave", "Offer to save and update logins", "After you sign in or change a password, asks before saving."],
  ["copyTotp", "Copy the 2FA code after filling", "When a login has an authenticator key, its code is copied for the next step."],
  ["badge", "Login count on the toolbar icon", "Shows how many logins match the current site."],
  ["contextMenu", "Right-click menu", "Fill, copy and generate from the page's context menu."],
];
const DEFAULTS = { inlineMenu: true, autoOpen: true, offerSave: true, copyTotp: true, badge: true, contextMenu: true, neverSave: [] };
async function loadSettings() {
  const r = await chrome.storage.local.get("settings");
  return { ...DEFAULTS, ...((r && r.settings) || {}) };
}
async function renderSettings() {
  const s = await loadSettings();
  const box = $("prefs");
  box.textContent = "";
  for (const [key, title, text] of PREFS) {
    const l = h("label", "pref");
    const pt = h("div", "pt");
    pt.append(h("b", "", title), h("span", "", text));
    const input = h("input");
    input.type = "checkbox";
    input.checked = s[key] !== false;
    input.addEventListener("change", async () => {
      const cur = await loadSettings();
      cur[key] = input.checked;
      await chrome.storage.local.set({ settings: cur });
    });
    l.append(pt, input, h("span", "tog"));
    box.append(l);
  }
  const nv = $("never");
  nv.textContent = "";
  if (!s.neverSave.length) nv.append(h("div", "none", "No sites excluded. Choose “Never for this site” in a save prompt to add one."));
  for (const host of s.neverSave) {
    const row = h("div", "nv");
    row.append(h("span", "", host), iconBtn("x", "Remove " + host, async () => {
      const cur = await loadSettings();
      cur.neverSave = cur.neverSave.filter((x) => x !== host);
      await chrome.storage.local.set({ settings: cur });
      renderSettings();
    }));
    nv.append(row);
  }
  const keys = $("keys");
  keys.textContent = "";
  const cmds = await chrome.commands.getAll();
  const names = { _execute_action: "Open this popup", "fill-login": "Fill login (again: next login)", "generate-password": "Generate, fill and copy a password" };
  for (const c of cmds) {
    const row = h("div", "k");
    row.append(h("span", "", names[c.name] || c.description), h("kbd", "", c.shortcut || "not set"));
    keys.append(row);
  }
}
$("shortcuts").addEventListener("click", () => chrome.tabs.create({ url: "chrome://extensions/shortcuts" }));

// ------------------------------------------------------------------------------- keyboard
function setKeyboardList(box) {
  box.onkeydown = (e) => {
    const rows = [...box.querySelectorAll(".row")];
    const i = rows.indexOf(document.activeElement);
    if (e.key === "ArrowDown" && i < rows.length - 1) { e.preventDefault(); rows[i + 1].focus(); }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (i > 0) rows[i - 1].focus();
      else if (view === "vault") $("q").focus();
    }
  };
}
document.addEventListener("keydown", (e) => {
  const typing = e.target instanceof HTMLInputElement && e.target.type !== "checkbox" && e.target.type !== "range";
  if (e.key === "/" && !typing) { e.preventDefault(); show("vault"); $("q").focus(); return; }
  if (e.altKey && /^[1-4]$/.test(e.key)) { e.preventDefault(); show(VIEWS[Number(e.key) - 1]); return; }
  if (e.key === "Escape" && view === "item") { e.preventDefault(); show("vault"); return; }
  if (view === "gen" && !typing && !e.ctrlKey && !e.metaKey) {
    if (e.key === "r" || e.key === "R") { e.preventDefault(); regen(); }
    if (e.key === "c" || e.key === "C") { e.preventDefault(); $("copy").click(); }
  }
});

// ------------------------------------------------------------------------------- header + start
$("openapp").addEventListener("click", () => send({ type: "show-app" }));
$("lock").addEventListener("click", async () => {
  const r = await send({ type: "lock" });
  if (r.t === "queued") {
    toast("Vault locked");
    status = { t: "status", locked: true };
    setChip("Locked", "warn");
    $("lock").hidden = true;
    show(view);
  }
});
// The app has already rewritten the extension folder; reloading picks the new files up.
$("reload").addEventListener("click", () => chrome.runtime.reload());
$("ver").textContent = `Local only // v${chrome.runtime.getManifest().version}`;

(async () => {
  [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabUrl = tab && tab.url ? tab.url : null;
  const stored = await chrome.storage.local.get(["gen", "lastView"]);
  if (stored.gen && typeof stored.gen === "object") gen = { ...gen, ...stored.gen };
  uiFromGen();
  await refreshStatus();
  // Open where it is most useful: this site's logins when there is a fillable page, else the last view.
  const start = tabUrl && fillable(tabUrl) ? "site" : VIEWS.includes(stored.lastView) && stored.lastView !== "site" ? stored.lastView : "vault";
  show(start);
  if (status.t !== "status" || status.locked) {
    if (status.t === "status") waitForUnlock();
  }
})();
