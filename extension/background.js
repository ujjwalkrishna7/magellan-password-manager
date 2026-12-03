// Magellan service worker: the only component that talks to the native host.
//
// Security rules:
// * The page URL used for matching ALWAYS comes from the browser (sender.url of the frame, tab.url,
//   contextMenus' frameUrl), never from data supplied by a web page or a content script.
// * Every message is checked against WHO sent it. Content scripts (which run next to untrusted
//   pages) get only what an in-page menu needs for their own frame; vault browsing, item details,
//   authenticator codes for arbitrary items, copying and locking are popup-only.
// * Credentials are delivered only to a frame of the origin they were matched for.
// * Secrets the user copies are put on the clipboard by the app (excluded from clipboard history
//   and cloud sync, auto-cleared), so they never pass through the browser for that.
// * Background lookups (badge, field hints, context menu, "save this login?") use requests the
//   native host never starts the app for.

const HOST = "com.magellan.passwords";
const TIMEOUT_MS = 10000;
const SAVE_TTL_MS = 3 * 60 * 1000;

// ---------------------------------------------------------------------------------- settings
const DEFAULTS = {
  inlineMenu: true, // Magellan button in login, card and address fields
  autoOpen: true, // open suggestions when the user clicks into a login field
  offerSave: true, // "Save login?" / "Update password?" prompts
  copyTotp: true, // after filling a login that has a 2FA key, copy the current code
  badge: true, // number of logins for the page on the toolbar icon
  contextMenu: true,
  neverSave: [], // hosts the user excluded from save prompts
};
let settings = { ...DEFAULTS };
const settingsReady = chrome.storage.local.get("settings").then((r) => {
  settings = sanitizeSettings(r && r.settings);
});
function sanitizeSettings(s) {
  const out = { ...DEFAULTS };
  if (s && typeof s === "object") {
    for (const k of Object.keys(DEFAULTS)) {
      if (k === "neverSave") out.neverSave = Array.isArray(s.neverSave) ? s.neverSave.filter((h) => typeof h === "string" && h.length <= 253).slice(0, 500) : [];
      else if (typeof s[k] === "boolean") out[k] = s[k];
    }
  }
  return out;
}
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.settings) {
    settings = sanitizeSettings(changes.settings.newValue);
    rebuildMenus();
    refreshActiveBadge();
  }
});

// ---------------------------------------------------------------------------------- native port
let port = null;
let queue = []; // FIFO: the native host answers strictly in request order

function resetPort(reason) {
  const p = port;
  port = null;
  const waiting = queue;
  queue = [];
  try { p && p.disconnect(); } catch (_) {}
  for (const w of waiting) {
    clearTimeout(w.timer);
    w.resolve({ t: "error", code: "no_app", message: reason || "Cannot reach Magellan." });
  }
}

function ensurePort() {
  if (port) return port;
  try {
    port = chrome.runtime.connectNative(HOST);
  } catch (e) {
    port = null;
    return null;
  }
  port.onMessage.addListener((msg) => {
    const w = queue.shift();
    if (w) {
      clearTimeout(w.timer);
      w.resolve(msg && typeof msg === "object" ? msg : { t: "error", code: "internal", message: "Bad reply." });
    }
  });
  port.onDisconnect.addListener(() => {
    const err = chrome.runtime.lastError && chrome.runtime.lastError.message;
    port = null;
    resetPort(err && /not found|forbidden/i.test(err) ? "Magellan browser integration is not installed. Open Magellan > Tools > Browser setup." : "Magellan is not running.");
  });
  return port;
}

function rawCall(request) {
  return new Promise((resolve) => {
    const p = ensurePort();
    if (!p) return resolve({ t: "error", code: "no_app", message: "Cannot start the Magellan bridge." });
    const entry = { resolve, timer: null };
    entry.timer = setTimeout(() => resetPort("Magellan did not respond."), TIMEOUT_MS); // also discards late replies
    queue.push(entry);
    try {
      p.postMessage(request);
    } catch (_) {
      resetPort("Cannot reach Magellan.");
    }
  });
}

// Tell the app which extension version is running (never starts the app). The app shows an
// "extension update" alert if it bundles a newer one.
const HELLO_EVERY_MS = 60 * 1000;
let lastHello = 0;
let extUpdate = false;
let lastLocked = null;

function sayHello(force) {
  const now = Date.now();
  if (!force && now - lastHello < HELLO_EVERY_MS) return;
  lastHello = now;
  call({ t: "hello", version: chrome.runtime.getManifest().version }, true);
  checkForNewFiles();
}

async function call(request, quiet) {
  if (!quiet) sayHello(false);
  const r = await rawCall(request);
  if (r && r.t === "status") {
    if (extUpdate !== (r.ext_update === true)) {
      extUpdate = r.ext_update === true;
      refreshActiveBadge();
    }
    if (lastLocked !== r.locked) {
      lastLocked = r.locked;
      refreshActiveBadge();
      rebuildMenus();
    }
  }
  return r;
}

// The app rewrites this unpacked extension's folder when it is updated, but Chrome keeps running
// the files it loaded. When the manifest on disk carries a different version (stable across two
// reads, so a half-written folder is never loaded), reload to pick the new files up.
let reloadCheck = null;
async function diskVersion() {
  try {
    const r = await fetch(chrome.runtime.getURL("manifest.json"), { cache: "no-store" });
    const m = await r.json();
    return typeof m.version === "string" ? m.version : null;
  } catch (_) {
    return null;
  }
}
function checkForNewFiles() {
  if (reloadCheck) return;
  reloadCheck = (async () => {
    const running = chrome.runtime.getManifest().version;
    const first = await diskVersion();
    if (first && first !== running) {
      await new Promise((r) => setTimeout(r, 4000));
      if ((await diskVersion()) === first) chrome.runtime.reload();
    }
  })().finally(() => { reloadCheck = null; });
}

// ---------------------------------------------------------------------------------- helpers
function isFillablePage(url) {
  try {
    const u = new URL(url);
    return u.protocol === "https:" || (u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname));
  } catch (_) {
    return false;
  }
}
function originOf(url) {
  try {
    const o = new URL(url).origin;
    return o && o !== "null" ? o : null;
  } catch (_) {
    return null;
  }
}
function hostOf(url) {
  try {
    return new URL(url).hostname;
  } catch (_) {
    return "";
  }
}
// Rough "same site" (no public-suffix list here): last two labels, or three when the second-level
// label looks like a country registry (co.uk, com.au...). Only used to decide whether to WARN.
function siteOf(host) {
  const parts = String(host).toLowerCase().split(".").filter(Boolean);
  if (parts.length <= 2 || /^\d+$/.test(parts[parts.length - 1])) return parts.join(".");
  const sld = parts[parts.length - 2];
  const n = sld.length <= 3 && parts[parts.length - 1].length === 2 ? 3 : 2;
  return parts.slice(-n).join(".");
}
const str = (v, max) => (typeof v === "string" && v.length <= max ? v : null);
const ID_RE = /^[0-9a-f]{1,64}$/;
const validId = (v) => typeof v === "string" && ID_RE.test(v);

// Who sent a message. Our popup is recognised by its extension URL (web pages cannot load it: it is
// not web-accessible, and content scripts never run in extension pages); everything else from a tab
// is a content script next to an untrusted page.
const EXT_ORIGIN = new URL(chrome.runtime.getURL("/")).origin;
function senderKind(sender) {
  if (!sender || sender.id !== chrome.runtime.id || !sender.url) return null;
  let u;
  try {
    u = new URL(sender.url);
  } catch (_) {
    return null;
  }
  if (u.origin === EXT_ORIGIN) return u.pathname === "/popup.html" ? "popup" : null;
  if (sender.tab && typeof sender.tab.id === "number" && typeof sender.frameId === "number") return "content";
  return null;
}

async function tabById(tabId) {
  try {
    return await chrome.tabs.get(tabId);
  } catch (_) {
    return null;
  }
}

// Deliver data to ONE frame, and only to a document of the origin the data was matched for (the
// frame may have navigated meanwhile). The content script re-checks its own origin too.
async function deliver(tabId, frameId, url, payload) {
  const origin = originOf(url);
  if (!origin) throw new Error("bad origin");
  if (frameId === 0) {
    const t = await tabById(tabId);
    if (!t || originOf(t.url) !== origin) throw new Error("tab navigated");
  }
  const r = await chrome.tabs.sendMessage(tabId, { ...payload, origin }, { frameId });
  if (!r || r.ok !== true) throw new Error((r && r.reason) || "not filled");
  return r;
}

// Logins filled recently in a tab: lets a multi-step sign-in (username page, then password page)
// offer the same login first on the next step. Kept in memory only.
const lastFill = new Map(); // tabId -> { id, site, at }
function rememberFill(tabId, id, url) {
  lastFill.set(tabId, { id, site: siteOf(hostOf(url)), at: Date.now() });
}
function orderMatches(tabId, url, items) {
  const lf = lastFill.get(tabId);
  const recent = lf && Date.now() - lf.at < 5 * 60 * 1000 && lf.site === siteOf(hostOf(url)) ? lf.id : null;
  return [...items].sort((a, b) => (b.id === recent) - (a.id === recent) || (b.favorite === true) - (a.favorite === true)).map((i) => ({ ...i, recent: i.id === recent }));
}

async function afterLoginFill(tabId, id, url, r) {
  rememberFill(tabId, id, url);
  if (settings.copyTotp && r.totp) {
    const c = await call({ t: "copy", id, field: "totp" });
    return c.t === "queued";
  }
  return false;
}

// ---------------------------------------------------------------------------------- generator
function genRequest(o) {
  o = o && typeof o === "object" ? o : {};
  const int = (v, lo, hi) => (Number.isInteger(v) && v >= lo && v <= hi ? v : null);
  const bool = (v) => (typeof v === "boolean" ? v : null);
  return {
    t: "generate",
    length: int(o.length, 8, 128),
    symbols: bool(o.symbols),
    digits: bool(o.digits),
    uppercase: bool(o.uppercase),
    avoid_ambiguous: bool(o.avoidAmbiguous),
    passphrase: bool(o.passphrase),
    words: int(o.words, 3, 20),
    separator: typeof o.separator === "string" && o.separator.length <= 3 ? o.separator : null,
    capitalize: bool(o.capitalize),
    number: bool(o.number),
  };
}
async function genOptions() {
  try {
    const r = await chrome.storage.local.get("gen");
    return r && r.gen && typeof r.gen === "object" ? r.gen : {};
  } catch (_) {
    return {};
  }
}

// ---------------------------------------------------------------------------------- save prompts
// A login the user just submitted, waiting for their answer in the page's "Save login?" bar.
// Held in memory and in session storage (RAM only, and not readable by content scripts) so it
// survives the service worker being suspended across the page navigation that follows a sign-in.
let saves = new Map(); // tabId -> candidate
const savesReady = chrome.storage.session
  .get("saves")
  .then((r) => {
    const now = Date.now();
    for (const c of (r && r.saves) || []) if (c && now - c.at < SAVE_TTL_MS) saves.set(c.tabId, c);
  })
  .catch(() => {});
function persistSaves() {
  const now = Date.now();
  for (const [k, c] of saves) if (now - c.at >= SAVE_TTL_MS) saves.delete(k);
  chrome.storage.session.set({ saves: [...saves.values()] }).catch(() => {});
}
function candidateView(c) {
  return c ? { key: c.key, action: c.action, name: c.name, host: c.host, username: c.username } : null;
}
async function promptSave(tabId) {
  await savesReady;
  const c = saves.get(tabId);
  if (!c || Date.now() - c.at >= SAVE_TTL_MS) return;
  try {
    await chrome.tabs.sendMessage(tabId, { type: "save-prompt", save: candidateView(c) }, { frameId: 0 });
  } catch (_) {}
}

async function onSaveCandidate(sender, msg) {
  await settingsReady;
  await savesReady;
  const url = sender.url;
  const host = hostOf(url);
  if (!settings.offerSave || !isFillablePage(url) || settings.neverSave.includes(host)) return { ok: false };
  let username = str(msg.username, 1024);
  const password = str(msg.password, 4096);
  if (username === null || !password) return { ok: false };
  const tabId = sender.tab.id;
  if (!username) {
    // Username-first sign-in: use what was typed on the previous step of the same site.
    const ru = rememberedUsers.get(tabId);
    if (ru && Date.now() - ru.at < 10 * 60 * 1000 && ru.site === siteOf(host)) username = ru.value;
  }
  const prev = saves.get(tabId);
  if (prev && prev.url === url && prev.username === username && prev.password === password) return { ok: true, pending: true };
  const pv = await call({ t: "save_preview", url, username, password }, true);
  let action;
  if (pv.t === "save_preview") action = pv.action;
  else if (pv.t === "error" && pv.code === "locked") action = "locked";
  else return { ok: false }; // app not running: never start it because a form was submitted
  if (action !== "new" && action !== "update" && action !== "locked") return { ok: true, pending: false };
  const key = crypto.randomUUID();
  saves.set(tabId, { key, tabId, url, host, username, password, action, name: pv.name || host, at: Date.now() });
  persistSaves();
  return { ok: true, pending: true };
}

async function onSaveAnswer(sender, msg) {
  await savesReady;
  const tabId = sender.tab.id;
  const c = saves.get(tabId);
  if (!c || msg.key !== c.key || Date.now() - c.at >= SAVE_TTL_MS) return { state: "gone" };
  if (msg.choice === "never") {
    saves.delete(tabId);
    persistSaves();
    if (!settings.neverSave.includes(c.host)) {
      settings.neverSave = [...settings.neverSave, c.host].slice(-500);
      await chrome.storage.local.set({ settings });
    }
    return { state: "never" };
  }
  if (msg.choice !== "save") {
    saves.delete(tabId);
    persistSaves();
    return { state: "dismissed" };
  }
  const pv = await call({ t: "save_preview", url: c.url, username: c.username, password: c.password });
  if (pv.t === "error" && (pv.code === "locked" || pv.code === "no_app")) {
    c.action = "locked";
    c.at = Date.now();
    persistSaves();
    call({ t: "show_app" });
    return { state: "locked", save: candidateView(c) };
  }
  if (pv.t !== "save_preview") return { state: "error", message: pv.message || "Could not save." };
  if (pv.action === "exists") {
    saves.delete(tabId);
    persistSaves();
    return { state: "saved", action: "exists" };
  }
  const r = await call({ t: "save_login", url: c.url, username: c.username, password: c.password, approved: true });
  saves.delete(tabId);
  persistSaves();
  if (r.t !== "queued") return { state: "error", message: r.message || "Could not save." };
  rebuildBadgeSoon(tabId);
  return { state: "saved", action: pv.action };
}

const rememberedUsers = new Map(); // tabId -> { value, site, at } (memory only)

chrome.tabs.onRemoved.addListener((tabId) => {
  rememberedUsers.delete(tabId);
  lastFill.delete(tabId);
  lastFocus.delete(tabId);
  badgeCache.delete(tabId);
  if (saves.delete(tabId)) persistSaves();
});

// ---------------------------------------------------------------------------------- badge
const badgeCache = new Map(); // tabId -> { url, at, count, items }
async function peek(tabId, url, maxAgeMs) {
  const c = badgeCache.get(tabId);
  if (c && c.url === url && Date.now() - c.at < maxAgeMs) return c;
  const r = await call({ t: "peek", url }, true);
  const e = { url, at: Date.now(), state: r.t === "matches" ? "ok" : r.code === "locked" ? "locked" : "offline", items: r.t === "matches" ? r.items : [] };
  badgeCache.set(tabId, e);
  return e;
}
async function updateBadge(tab) {
  if (!tab || typeof tab.id !== "number" || tab.id < 0) return;
  await settingsReady;
  let text = "";
  if (extUpdate) text = "!";
  else if (settings.badge && tab.url && isFillablePage(tab.url)) {
    const p = await peek(tab.id, tab.url, 8000);
    if (p.state === "ok" && p.items.length) text = String(Math.min(p.items.length, 99));
  }
  try {
    await chrome.action.setBadgeText({ tabId: tab.id, text });
    await chrome.action.setBadgeBackgroundColor({ tabId: tab.id, color: extUpdate ? "#ffb02e" : "#4dff88" });
    if (chrome.action.setBadgeTextColor) await chrome.action.setBadgeTextColor({ tabId: tab.id, color: "#050505" });
    await chrome.action.setTitle({ tabId: tab.id, title: extUpdate ? "Magellan - extension update available" : text && text !== "!" ? `Magellan - ${text} login${text === "1" ? "" : "s"} for this site` : "Magellan" });
  } catch (_) {}
}
async function refreshActiveBadge() {
  try {
    const tabs = await chrome.tabs.query({ active: true });
    for (const t of tabs) {
      badgeCache.delete(t.id);
      updateBadge(t);
    }
  } catch (_) {}
}
function rebuildBadgeSoon(tabId) {
  setTimeout(async () => {
    badgeCache.delete(tabId);
    const t = await tabById(tabId);
    if (t) updateBadge(t);
    if (t && t.active) rebuildMenus();
  }, 1500);
}

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const t = await tabById(tabId);
  updateBadge(t);
  rebuildMenus();
});
chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.url) badgeCache.delete(tabId);
  if (info.status === "complete") {
    updateBadge(tab);
    if (tab.active) rebuildMenus();
    promptSave(tabId); // a sign-in usually navigates: ask on the page that follows
  }
});
chrome.windows.onFocusChanged.addListener(() => {
  refreshActiveBadge();
  rebuildMenus();
});

// ---------------------------------------------------------------------------------- context menu
let menuBuild = Promise.resolve();
let menuTimer = null;
function rebuildMenus() {
  clearTimeout(menuTimer);
  menuTimer = setTimeout(() => {
    menuBuild = menuBuild.then(buildMenus, buildMenus);
  }, 120);
}
const create = (props) =>
  new Promise((res) => {
    chrome.contextMenus.create(props, () => {
      void chrome.runtime.lastError;
      res();
    });
  });
async function buildMenus() {
  await settingsReady;
  await new Promise((r) => chrome.contextMenus.removeAll(r));
  if (!settings.contextMenu) return;
  const contexts = ["page", "editable", "frame", "selection", "link", "image"];
  await create({ id: "root", title: "Magellan", contexts });
  let tab = null;
  try {
    [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  } catch (_) {}
  let state = "offline";
  let items = [];
  if (tab && tab.url && isFillablePage(tab.url)) {
    const p = await peek(tab.id, tab.url, 8000);
    state = p.state;
    items = orderMatches(tab.id, tab.url, p.items).filter((i) => !i.reprompt).slice(0, 12);
  }
  if (state === "locked") {
    await create({ id: "show", parentId: "root", title: "Unlock Magellan...", contexts });
  } else if (items.length) {
    const label = (i) => (i.username ? `${i.name} (${i.username})` : i.name).replace(/&/g, "&&").slice(0, 80);
    for (const [group, title, filter] of [
      ["fill", "Autofill", () => true],
      ["user", "Copy username", (i) => !!i.username],
      ["pass", "Copy password", () => true],
      ["totp", "Copy verification code", (i) => i.has_totp],
    ]) {
      const list = items.filter(filter);
      if (!list.length) continue;
      await create({ id: group, parentId: "root", title, contexts });
      for (const i of list) await create({ id: `${group}:${i.id}`, parentId: group, title: label(i), contexts });
    }
    await create({ id: "sep1", parentId: "root", type: "separator", contexts });
  }
  await create({ id: "gen", parentId: "root", title: "Generate password (fill and copy)", contexts });
  if (state === "offline") await create({ id: "show", parentId: "root", title: "Open Magellan", contexts });
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const id = String(info.menuItemId);
  if (id === "show") return call({ t: "show_app" });
  if (!tab || typeof tab.id !== "number") return;
  const frameId = typeof info.frameId === "number" ? info.frameId : 0;
  const url = frameId === 0 ? tab.url : info.frameUrl;
  if (id === "gen") return generateFillCopy(tab.id, frameId, url);
  const [group, itemId] = id.split(":");
  if (!validId(itemId)) return;
  if (group === "user" || group === "pass" || group === "totp") {
    return call({ t: "copy", id: itemId, field: group === "user" ? "username" : group === "pass" ? "password" : "totp" });
  }
  if (group === "fill" && url && isFillablePage(url)) {
    const r = await call({ t: "fill", id: itemId, url });
    if (r.t !== "fill") return;
    try {
      await deliver(tab.id, frameId, url, { type: "fill-creds", username: r.username, password: r.password, totp: r.totp || null });
      const copied = await afterLoginFill(tab.id, itemId, url, r);
      if (copied) toast(tab.id, frameId, "Filled - verification code copied");
    } catch (_) {}
  }
});

function toast(tabId, frameId, text) {
  chrome.tabs.sendMessage(tabId, { type: "toast", text }, { frameId }).catch(() => {});
}

// ---------------------------------------------------------------------------------- commands
const lastFocus = new Map(); // tabId -> { frameId, url, at } of the last focused fillable field
const cycle = new Map(); // tabId -> { url, index, at } for repeated Ctrl+Shift+L

async function generateFillCopy(tabId, frameId, url) {
  const g = await call(genRequest(await genOptions()));
  if (g.t !== "generated") return;
  if (url && isFillablePage(url)) {
    try {
      await deliver(tabId, frameId, url, { type: "fill-generated", password: g.password });
    } catch (_) {}
  }
  const c = await call({ t: "copy_text", text: g.password });
  if (c.t === "queued") toast(tabId, frameId, "Generated password copied");
}

chrome.commands.onCommand.addListener(async (command, cmdTab) => {
  let tab = cmdTab;
  if (!tab) [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || typeof tab.id !== "number" || !tab.url) return;
  const lf = lastFocus.get(tab.id);
  const target = lf && Date.now() - lf.at < 10 * 60 * 1000 && isFillablePage(lf.url) ? lf : { frameId: 0, url: tab.url };
  if (command === "generate-password") return generateFillCopy(tab.id, target.frameId, target.url);
  if (command !== "fill-login" || !isFillablePage(target.url)) return;
  const q = await call({ t: "query", url: target.url });
  if (q.t !== "matches") {
    if (q.t === "error" && q.code === "locked") call({ t: "show_app" });
    return;
  }
  const items = orderMatches(tab.id, target.url, q.items).filter((i) => !i.reprompt);
  if (!items.length) {
    try { await chrome.action.openPopup(); } catch (_) {}
    return;
  }
  // Pressing the shortcut again within a few seconds fills the next login.
  const prev = cycle.get(tab.id);
  const index = prev && prev.url === target.url && Date.now() - prev.at < 8000 ? (prev.index + 1) % items.length : 0;
  cycle.set(tab.id, { url: target.url, index, at: Date.now() });
  const it = items[index];
  const r = await call({ t: "fill", id: it.id, url: target.url });
  if (r.t !== "fill") return;
  try {
    await deliver(tab.id, target.frameId, target.url, { type: "fill-creds", username: r.username, password: r.password, totp: r.totp || null });
    const copied = await afterLoginFill(tab.id, it.id, target.url, r);
    const more = items.length > 1 ? ` (${index + 1}/${items.length})` : "";
    toast(tab.id, target.frameId, `Filled ${it.name}${more}${copied ? " - code copied" : ""}`);
  } catch (_) {}
});

// ---------------------------------------------------------------------------------- messages
const showAppGate = { at: 0 };

async function fromContent(msg, sender) {
  const url = sender.url;
  const tabId = sender.tab.id;
  const frameId = sender.frameId;
  switch (msg.type) {
    case "config": {
      await settingsReady;
      const top = sender.tab.url || "";
      const embedded = frameId !== 0 && originOf(top) !== originOf(url) ? hostOf(top) : null;
      const crossSite = embedded !== null && siteOf(hostOf(top)) !== siteOf(hostOf(url));
      return {
        inlineMenu: settings.inlineMenu,
        autoOpen: settings.autoOpen,
        offerSave: settings.offerSave && !settings.neverSave.includes(hostOf(url)),
        fillable: isFillablePage(url),
        embedded,
        crossSite,
        host: hostOf(url),
      };
    }
    case "focus":
      if (isFillablePage(url)) lastFocus.set(tabId, { frameId, url, at: Date.now() });
      return { ok: true };
    case "peek": {
      if (!isFillablePage(url)) return { t: "matches", items: [] };
      const r = await call({ t: "peek", url }, true);
      return r.t === "matches" ? { ...r, items: orderMatches(tabId, url, r.items) } : r;
    }
    case "query": {
      if (!isFillablePage(url)) return { t: "matches", items: [] };
      const r = await call({ t: "query", url });
      return r.t === "matches" ? { ...r, items: orderMatches(tabId, url, r.items) } : r;
    }
    case "fill": {
      if (!isFillablePage(url) || !validId(msg.id)) return { t: "error", code: "bad_request", message: "Not a fillable page." };
      const r = await call({ t: "fill", id: msg.id, url });
      if (r.t === "fill" && !msg.onlyTotp) r.totpCopied = await afterLoginFill(tabId, msg.id, url, r);
      return r;
    }
    case "list-fillable": {
      // Only cards or identities, only to secure pages: what a checkout / address form can use.
      const kinds = msg.kind === "card" ? ["card"] : msg.kind === "identity" ? ["identity"] : null;
      if (!kinds || !isFillablePage(url)) return { t: "items", items: [] };
      return call({ t: "list", query: "", kinds }, true);
    }
    case "fill-card":
    case "fill-identity":
      if (!isFillablePage(url) || !validId(msg.id)) return { t: "error", code: "bad_request", message: "Not a fillable page." };
      return call({ t: msg.type === "fill-card" ? "fill_card" : "fill_identity", id: msg.id, url });
    case "generate":
      return call(genRequest({ ...(await genOptions()), ...(msg.options || {}) }));
    case "show-app": {
      // Rate-limited: a page cannot use our menu to keep stealing focus.
      if (Date.now() - showAppGate.at < 3000) return { t: "queued" };
      showAppGate.at = Date.now();
      return call({ t: "show_app" });
    }
    case "save-candidate":
      return onSaveCandidate(sender, msg);
    case "remember-user": {
      const v = str(msg.value, 1024);
      if (v && isFillablePage(url)) rememberedUsers.set(tabId, { value: v.trim(), site: siteOf(hostOf(url)), at: Date.now() });
      return { ok: true };
    }
    case "save-ready":
      setTimeout(() => promptSave(tabId), 150);
      return { ok: true };
    case "save-pending": {
      if (frameId !== 0) return { save: null };
      await savesReady;
      const c = saves.get(tabId);
      return { save: c && Date.now() - c.at < SAVE_TTL_MS ? candidateView(c) : null };
    }
    case "save-answer":
      if (frameId !== 0) return { state: "gone" };
      return onSaveAnswer(sender, msg);
    // ---- passkeys: the page URL is the browser's (sender.url); everything else is validated by the app
    case "passkey_create":
    case "passkey_get":
    case "passkey_poll":
    case "passkey_cancel": {
      const errFallback = { t: "error", code: "bad_request", message: "Not a passkey-capable page." };
      if (frameId !== 0) return errFallback;
      if (msg.type === "passkey_poll" || msg.type === "passkey_cancel") {
        if (typeof msg.ticket !== "string" || msg.ticket.length > 64) return errFallback;
        return call({ t: msg.type, ticket: msg.ticket });
      }
      if (!isFillablePage(url)) return errFallback;
      const rpId = typeof msg.rpId === "string" ? msg.rpId : null;
      if (msg.type === "passkey_get") {
        return call({ t: "passkey_get", url, rp_id: rpId, challenge: String(msg.challenge), allow: Array.isArray(msg.allow) ? msg.allow.map(String) : [] });
      }
      return call({
        t: "passkey_create",
        url,
        rp_id: rpId,
        rp_name: String(msg.rpName || ""),
        user_id: String(msg.userId),
        user_name: String(msg.userName || ""),
        user_display_name: String(msg.userDisplayName || ""),
        challenge: String(msg.challenge),
        algs: Array.isArray(msg.algs) ? msg.algs.filter(Number.isInteger) : [],
        exclude: Array.isArray(msg.exclude) ? msg.exclude.map(String) : [],
      });
    }
    default:
      return { t: "error", code: "bad_request", message: "Unknown request." };
  }
}

async function fromPopup(msg) {
  // The popup acts on the tab it was opened for; its URL is looked up here, never taken from it.
  const tab = typeof msg.tabId === "number" ? await tabById(msg.tabId) : null;
  const url = tab && tab.url;
  switch (msg.type) {
    case "status":
      return call({ t: "status" });
    case "query": {
      if (!url || !isFillablePage(url)) return { t: "matches", items: [] };
      const r = await call({ t: "query", url });
      if (r.t === "matches") {
        badgeCache.delete(tab.id);
        updateBadge(tab);
        return { ...r, items: orderMatches(tab.id, url, r.items) };
      }
      return r;
    }
    case "fill": {
      if (!url || !isFillablePage(url) || !validId(msg.id)) return { t: "error", code: "bad_request", message: "This page cannot be filled." };
      const r = await call({ t: "fill", id: msg.id, url });
      if (r.t !== "fill") return r;
      try {
        await deliver(tab.id, 0, url, { type: "fill-creds", username: r.username, password: r.password, totp: r.totp || null, onlyTotp: !!msg.onlyTotp });
      } catch (e) {
        return { t: "error", code: "no_page", message: e && e.message === "no fields" ? "No login form found on this page." : "Reload the page and try again." };
      }
      const copied = msg.onlyTotp ? false : await afterLoginFill(tab.id, msg.id, url, r);
      return { t: "filled", totpCopied: copied };
    }
    case "fill-card":
    case "fill-identity": {
      if (!url || !isFillablePage(url) || !validId(msg.id)) return { t: "error", code: "bad_request", message: "This page cannot be filled." };
      const r = await call({ t: msg.type === "fill-card" ? "fill_card" : "fill_identity", id: msg.id, url });
      if (r.t !== "card" && r.t !== "identity") return r;
      try {
        await deliver(tab.id, 0, url, { type: msg.type === "fill-card" ? "fill-card" : "fill-identity", data: r });
      } catch (_) {
        return { t: "error", code: "no_page", message: msg.type === "fill-card" ? "No card form found on this page (embedded payment forms: use the Magellan button inside the card field)." : "No address form found on this page." };
      }
      return { t: "filled" };
    }
    case "fill-generated": {
      if (!url || !isFillablePage(url) || typeof msg.password !== "string" || !msg.password || msg.password.length > 512) return { t: "error", code: "bad_request", message: "This page cannot be filled." };
      try {
        await deliver(tab.id, 0, url, { type: "fill-generated", password: msg.password });
      } catch (_) {
        return { t: "error", code: "no_page", message: "No password field found on this page." };
      }
      return { t: "filled" };
    }
    case "list":
      return call({ t: "list", query: str(msg.query, 256) || "", kinds: Array.isArray(msg.kinds) ? msg.kinds.filter((k) => ["login", "card", "identity", "note"].includes(k)) : [] });
    case "item":
      return validId(msg.id) ? call({ t: "item", id: msg.id }) : { t: "error", code: "bad_request", message: "Bad item." };
    case "totp":
      return validId(msg.id) ? call({ t: "totp", id: msg.id }) : { t: "error", code: "bad_request", message: "Bad item." };
    case "copy":
      if (!validId(msg.id) || typeof msg.field !== "string" || !/^(username|password|totp|notes|card_[a-z]+|id_[a-z]+|field:\d{1,3})$/.test(msg.field)) return { t: "error", code: "bad_request", message: "Bad field." };
      return call({ t: "copy", id: msg.id, field: msg.field });
    case "copy-text":
      if (typeof msg.text !== "string" || !msg.text || msg.text.length > 4096) return { t: "error", code: "bad_request", message: "Nothing to copy." };
      return call({ t: "copy_text", text: msg.text });
    case "generate":
      return call(genRequest(msg.options));
    case "show-app":
      return call({ t: "show_app" });
    case "lock": {
      const r = await call({ t: "lock" });
      badgeCache.clear();
      lastLocked = true;
      refreshActiveBadge();
      rebuildMenus();
      return r;
    }
    default:
      return { t: "error", code: "bad_request", message: "Unknown request." };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const kind = senderKind(sender);
  if (!kind || !msg || typeof msg !== "object" || typeof msg.type !== "string") return false;
  (kind === "content" ? fromContent(msg, sender) : fromPopup(msg)).then(sendResponse, () => sendResponse({ t: "error", code: "internal", message: "Internal error." }));
  return true; // async response
});

chrome.runtime.onInstalled.addListener(() => {
  sayHello(true);
  rebuildMenus();
});
chrome.runtime.onStartup.addListener(() => {
  sayHello(true);
  rebuildMenus();
});
sayHello(true);
rebuildMenus();
