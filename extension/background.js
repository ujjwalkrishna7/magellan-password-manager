// Magellan service worker: the only component that talks to the native host.
// Security: the page URL used for matching ALWAYS comes from the browser (sender.url / tab.url),
// never from data supplied by a web page or content script.

const HOST = "com.magellan.passwords";
const TIMEOUT_MS = 10000;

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
      w.resolve(msg);
    }
  });
  port.onDisconnect.addListener(() => {
    const err = chrome.runtime.lastError && chrome.runtime.lastError.message;
    port = null;
    resetPort(err && /not found|forbidden/i.test(err) ? "Magellan browser integration is not installed. Open Magellan > Settings > Chrome autofill." : "Magellan is not running.");
  });
  return port;
}

// Tell the app which extension version is running (it never starts the app for this). The app then
// shows an "extension update" alert if it bundles a newer one. Repeated now and then because the app
// forgets it whenever it restarts.
const HELLO_EVERY_MS = 60 * 1000;
let lastHello = 0;

function showUpdateBadge(on) {
  try {
    chrome.action.setBadgeText({ text: on ? "!" : "" });
    if (on) {
      chrome.action.setBadgeBackgroundColor({ color: "#e3b865" });
      chrome.action.setBadgeTextColor && chrome.action.setBadgeTextColor({ color: "#0e181d" });
      chrome.action.setTitle({ title: "Magellan - extension update available" });
    } else {
      chrome.action.setTitle({ title: "Magellan" });
    }
  } catch (_) {}
}

function sayHello(force) {
  const now = Date.now();
  if (!force && now - lastHello < HELLO_EVERY_MS) return;
  lastHello = now;
  call({ t: "hello", version: chrome.runtime.getManifest().version }, true);
}

function call(request, quiet) {
  if (!quiet) sayHello(false);
  return rawCall(request).then((r) => {
    if (r && r.t === "status") showUpdateBadge(r.ext_update === true);
    return r;
  });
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
    return new URL(url).origin;
  } catch (_) {
    return null;
  }
}

// Deliver credentials to a tab's top frame, but only to a document of the origin that was matched:
// the tab may have navigated elsewhere while the app was answering. The content script re-checks
// its own location.origin before touching the page.
async function deliverFill(tabId, url, r, onlyTotp) {
  const origin = originOf(url);
  if (!origin) throw new Error("bad origin");
  const t = await chrome.tabs.get(tabId);
  if (!t || originOf(t.url) !== origin) throw new Error("tab navigated");
  await chrome.tabs.sendMessage(tabId, { type: "fill-creds", origin, username: r.username, password: r.password, totp: r.totp, onlyTotp: !!onlyTotp }, { frameId: 0 });
}

async function tabUrl(tabId) {
  try {
    const t = await chrome.tabs.get(tabId);
    return t && t.url;
  } catch (_) {
    return null;
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    // Origin of the request: content script => the sending frame's URL (browser-verified);
    // popup => the active tab's URL looked up here.
    let url = sender.url || null;
    let tabId = sender.tab ? sender.tab.id : null;
    if (!sender.tab && msg && typeof msg.tabId === "number") {
      tabId = msg.tabId;
      url = await tabUrl(tabId);
    }
    switch (msg && msg.type) {
      case "status":
        return call({ t: "status" });
      case "generate":
        return call({ t: "generate", length: Number.isInteger(msg.length) ? msg.length : null, symbols: typeof msg.symbols === "boolean" ? msg.symbols : null });
      case "query":
        if (!url || !isFillablePage(url)) return { t: "matches", items: [] };
        return call({ t: "query", url });
      case "fill": {
        if (!url || !isFillablePage(url) || typeof msg.id !== "string") return { t: "error", code: "bad_request", message: "Not a fillable page." };
        const r = await call({ t: "fill", id: msg.id, url });
        if (r.t === "fill" && !sender.tab && tabId !== null) {
          // Popup-initiated: deliver to the page's top frame only.
          try {
            await deliverFill(tabId, url, r, msg.onlyTotp);
          } catch (_) {
            return { t: "error", code: "no_page", message: "Reload the page and try again." };
          }
          return { t: "filled", totp: r.totp || null };
        }
        return r;
      }
      // ---- passkeys: the page URL is the browser's (sender.url); everything else is validated by the app
      case "passkey_create":
      case "passkey_get":
      case "passkey_poll":
      case "passkey_cancel": {
        const errFallback = { t: "error", code: "bad_request", message: "Not a passkey-capable page." };
        if (msg.type === "passkey_poll" || msg.type === "passkey_cancel") {
          if (!sender.tab || typeof msg.ticket !== "string" || msg.ticket.length > 64) return errFallback;
          return call({ t: msg.type, ticket: msg.ticket });
        }
        if (!sender.tab || !url || !isFillablePage(url)) return errFallback;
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
      case "save":
        if (!url || !isFillablePage(url)) return { t: "error", code: "bad_request", message: "Not a savable page." };
        if (typeof msg.password !== "string" || typeof msg.username !== "string") return { t: "error", code: "bad_request", message: "Bad request." };
        return call({ t: "save_login", url, username: msg.username, password: msg.password });
      default:
        return { t: "error", code: "bad_request", message: "Unknown request." };
    }
  })().then(sendResponse, () => sendResponse({ t: "error", code: "internal", message: "Internal error." }));
  return true; // async response
});

// Keyboard shortcut: fill when there is exactly one matching login.
chrome.commands.onCommand.addListener(async (command) => {
  if (command !== "fill-login") return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url || !isFillablePage(tab.url)) return;
  const q = await call({ t: "query", url: tab.url });
  if (q.t === "matches" && q.items.length === 1) {
    const r = await call({ t: "fill", id: q.items[0].id, url: tab.url });
    if (r.t === "fill") {
      try {
        await deliverFill(tab.id, tab.url, r, false);
      } catch (_) {}
    }
  } else {
    try { await chrome.action.openPopup(); } catch (_) {}
  }
});

chrome.runtime.onInstalled.addListener(() => sayHello(true));
chrome.runtime.onStartup.addListener(() => sayHello(true));
sayHello(true);
