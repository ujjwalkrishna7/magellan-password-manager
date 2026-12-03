// Magellan content script (top frame only).
// - Shows a small in-page button on login / sign-up / 2FA fields. Filling happens ONLY after a
//   trusted (user) click; nothing is ever auto-filled on page load.
// - The overlay lives in a CLOSED shadow root so page scripts cannot read or script it.
// - The page URL used for matching is determined by the browser in the background worker.

(() => {
  if (window.top !== window) return;

  const send = (msg) => new Promise((res) => {
    try { chrome.runtime.sendMessage(msg, (r) => res(r || { t: "error", code: "internal", message: "No response" })); }
    catch (_) { res({ t: "error", code: "no_app", message: "Extension reloaded - refresh the page." }); }
  });

  // ---------------------------------------------------------------- field detection
  const visible = (el) => {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 12 || r.height < 12) return false;
    const s = getComputedStyle(el);
    return s.visibility !== "hidden" && s.display !== "none" && s.opacity !== "0";
  };
  const TEXTY = ["text", "email", "tel", ""];
  const isPassword = (el) => el instanceof HTMLInputElement && el.type === "password";
  const isOtp = (el) => {
    if (!(el instanceof HTMLInputElement) || !["text", "tel", "number", "password"].includes(el.type)) return false;
    const hint = `${el.autocomplete} ${el.name} ${el.id} ${el.placeholder} ${el.getAttribute("aria-label") || ""}`.toLowerCase();
    return el.autocomplete === "one-time-code" || /(^|[^a-z])(otp|totp|2fa|mfa|verification code|security code|authenticator|one-time)/.test(hint);
  };
  const isUserField = (el) => {
    if (!(el instanceof HTMLInputElement) || !TEXTY.includes(el.type) || el.readOnly || el.disabled) return false;
    if (isOtp(el) || el.type === "search") return false;
    const hint = `${el.autocomplete} ${el.name} ${el.id} ${el.placeholder}`.toLowerCase();
    return /user|email|login|account|identifier|phone/.test(hint) || el.autocomplete === "username";
  };

  function scopeOf(el) { return el.form || document; }
  function passwordFields(scope) { return [...scope.querySelectorAll("input[type=password]")].filter(visible); }
  function findUsername(scope, before) {
    const inputs = [...scope.querySelectorAll("input")].filter((i) => visible(i) && TEXTY.includes(i.type) && !i.readOnly && !i.disabled && !isOtp(i) && i.type !== "search");
    let cands = before ? inputs.filter((i) => before.compareDocumentPosition(i) & Node.DOCUMENT_POSITION_PRECEDING) : inputs;
    if (!cands.length) cands = inputs;
    const preferred = cands.filter(isUserField);
    return (preferred.length ? preferred : cands).slice(-1)[0] || null;
  }
  function isNewPasswordForm(pw) {
    const scope = scopeOf(pw);
    return pw.autocomplete === "new-password" || passwordFields(scope).length >= 2;
  }

  // ---------------------------------------------------------------- filling
  function setValue(el, value) {
    if (!el) return;
    const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value").set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fillCredentials(creds, anchor, onlyTotp) {
    const active = anchor && anchor.isConnected ? anchor : document.activeElement;
    if (creds.totp && (onlyTotp || (active && isOtp(active)))) {
      const otp = isOtp(active) ? active : [...document.querySelectorAll("input")].find((i) => visible(i) && isOtp(i));
      if (otp) { setValue(otp, creds.totp); return true; }
      if (onlyTotp) return false;
    }
    const pwScope = active && active instanceof HTMLInputElement ? scopeOf(active) : document;
    const pws = passwordFields(pwScope).length ? passwordFields(pwScope) : passwordFields(document);
    const pw = pws[0];
    const user = findUsername(pw ? scopeOf(pw) : document, pw) || (isUserField(active) ? active : null);
    if (user && creds.username) setValue(user, creds.username);
    if (pw) setValue(pw, creds.password);
    return !!(user || pw);
  }

  // ---------------------------------------------------------------- overlay (closed shadow DOM)
  const HOST_STYLE = "all: initial !important; position: fixed !important; z-index: 2147483647 !important; top: 0 !important; left: 0 !important; width: 0 !important; height: 0 !important;";
  const host = document.createElement("div");
  host.setAttribute("style", HOST_STYLE);
  const root = host.attachShadow({ mode: "closed" });

  // The Magellan mark (the pixel-art horned vault dial), drawn inline so the page can never block
  // or tamper with a separate image request.
  const MARK = '<svg width="100%" height="100%" viewBox="0 0 20 20" shape-rendering="crispEdges" aria-hidden="true"><rect width="20" height="20" fill="#050505"/><rect x=".5" y=".5" width="19" height="19" fill="none" stroke="#4a4a4a" stroke-width="1" vector-effect="non-scaling-stroke"/><g fill="#ffffff"><rect x="3" y="2" width="1" height="1"/><rect x="16" y="2" width="1" height="1"/><rect x="3" y="3" width="2" height="1"/><rect x="15" y="3" width="2" height="1"/><rect x="4" y="4" width="2" height="1"/><rect x="14" y="4" width="2" height="1"/><rect x="4" y="5" width="3" height="1"/><rect x="13" y="5" width="3" height="1"/></g><g fill="#c4c4c4"><rect x="5" y="6" width="10" height="1"/><rect x="5" y="7" width="2" height="1"/><rect x="13" y="7" width="2" height="1"/><rect x="4" y="8" width="2" height="1"/><rect x="14" y="8" width="2" height="1"/><rect x="4" y="9" width="1" height="1"/><rect x="15" y="9" width="1" height="1"/><rect x="3" y="10" width="2" height="1"/><rect x="15" y="10" width="2" height="1"/><rect x="3" y="11" width="1" height="1"/><rect x="16" y="11" width="1" height="1"/><rect x="3" y="12" width="1" height="1"/><rect x="16" y="12" width="1" height="1"/><rect x="3" y="13" width="2" height="1"/><rect x="15" y="13" width="2" height="1"/><rect x="4" y="14" width="1" height="1"/><rect x="15" y="14" width="1" height="1"/><rect x="4" y="15" width="2" height="1"/><rect x="14" y="15" width="2" height="1"/><rect x="5" y="16" width="2" height="1"/><rect x="13" y="16" width="2" height="1"/><rect x="7" y="17" width="6" height="1"/></g><g fill="#4dff88" class="key"><rect x="9" y="10" width="2" height="1"/><rect x="8" y="11" width="4" height="1"/><rect x="8" y="12" width="4" height="1"/><rect x="9" y="13" width="2" height="1"/><rect x="9" y="14" width="2" height="1"/><rect x="9" y="15" width="2" height="1"/></g></svg>';

  root.innerHTML = `
    <style>
      :host { all: initial; }
      * { box-sizing: border-box; font-family: Inter, system-ui, "Segoe UI", sans-serif; }
      .w { --bg: #0f0f0f; --hi: #1a1a1a; --border: #454545; --text: #f0f0f0; --muted: #8f8f8f; --faint: #595959; --ink: #f0f0f0; --on-ink: #050505; --venom: #4dff88; --shadow: rgba(0,0,0,.6);
           --mono: "JetBrains Mono", ui-monospace, Consolas, monospace; }
      @media (prefers-color-scheme: light) {
        .w { --bg: #f7f7f4; --hi: #e0e0db; --border: #8f8f88; --text: #0d0d0d; --muted: #5a5a55; --faint: #8d8d87; --ink: #0d0d0d; --on-ink: #f7f7f4; --venom: #0a8f3f; --shadow: rgba(0,0,0,.22); }
      }
      .btn { position: fixed; width: 24px; height: 24px; display: none; cursor: pointer; user-select: none; image-rendering: pixelated;
             box-shadow: 0 0 0 1px rgba(255,255,255,.28), 0 3px 10px rgba(0,0,0,.45); transition: transform .14s cubic-bezier(.22,1,.36,1), box-shadow .14s; }
      .btn svg { display: block; }
      .btn:hover { transform: translateY(-1px); box-shadow: 0 0 0 1px #4dff88, 0 4px 12px rgba(0,0,0,.5); }
      .menu { position: fixed; min-width: 270px; max-width: 340px; background: var(--bg); color: var(--text); border: 1px solid var(--border);
              box-shadow: 0 14px 34px var(--shadow); padding: 6px; display: none; font-size: 13px; line-height: 1.35; animation: drop .2s cubic-bezier(.22,1,.36,1); }
      @keyframes drop { from { transform: translateY(-4px); } }
      @media (prefers-reduced-motion: reduce) { .menu, .btn { animation: none; transition: none; } }
      .head { display: flex; align-items: center; gap: 8px; padding: 4px 6px 8px; margin-bottom: 4px; color: var(--muted);
              font: 10px/1 var(--mono); letter-spacing: .16em; text-transform: uppercase;
              background: repeating-linear-gradient(90deg, var(--border) 0 1px, transparent 1px 4px) left bottom / 100% 1px no-repeat; }
      .head i { width: 16px; height: 16px; display: block; image-rendering: pixelated; }
      .head::after { content: ""; margin-left: auto; width: 5px; height: 5px; background: var(--venom); box-shadow: 0 0 5px var(--venom); }
      .item { position: relative; display: flex; align-items: center; gap: 10px; padding: 7px 8px; cursor: pointer;
              background: linear-gradient(var(--hi), var(--hi)) left / 0% 100% no-repeat; transition: background-size .2s cubic-bezier(.22,1,.36,1); }
      .item:hover { background-size: 100% 100%; }
      .item:hover::before { content: ""; position: absolute; left: 0; top: 6px; bottom: 6px; width: 2px; background: var(--venom); }
      .av { width: 28px; height: 28px; flex: none; display: flex; align-items: center; justify-content: center; font-weight: 600; font-size: 13px; border: 1px solid var(--border); color: var(--text); }
      .gen .av { background: var(--ink); color: var(--on-ink); border-color: var(--ink); font-family: var(--mono); }
      .tx { min-width: 0; display: flex; flex-direction: column; }
      .tx b { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .tx span { color: var(--muted); font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .gen .tx b { font: 12px var(--mono); letter-spacing: .02em; }
      .note { padding: 8px 10px; color: var(--muted); font-size: 12.5px; }
    </style>
    <div class="w">
      <div class="btn" id="btn" title="Magellan">${MARK}</div>
      <div class="menu" id="menu"></div>
    </div>`;
  const btn = root.getElementById("btn");
  const menu = root.getElementById("menu");
  let target = null;
  let busy = false;

  // ---------------------------------------------------------------- anti-clickjacking
  // The host element lives in the page's DOM, so a hostile page can make our controls transparent,
  // cover them with a click-through decoy, or move them under the cursor right before a click.
  // A click is accepted only if the browser itself reports the control as fully visible and
  // unobscured (IntersectionObserver v2), our styling is intact, and the control has been shown
  // and stationary for a moment.
  const SETTLE_MS = 400;
  const seen = new WeakMap(); // element -> browser-verified visibility
  const io = typeof IntersectionObserver === "function" && typeof IntersectionObserverEntry === "function" && "isVisible" in IntersectionObserverEntry.prototype
    ? new IntersectionObserver((entries) => { for (const e of entries) seen.set(e.target, e.isVisible); }, { trackVisibility: true, delay: 100 })
    : null;
  if (io) { io.observe(btn); io.observe(menu); }
  const settledAt = new WeakMap(); // element -> time it last appeared or moved

  function moveTo(el, top, left) {
    if (el.style.top !== top || el.style.left !== left) {
      el.style.top = top;
      el.style.left = left;
      settledAt.set(el, performance.now());
    }
  }
  function showAs(el, display) {
    if (el.style.display !== display) {
      el.style.display = display;
      settledAt.set(el, performance.now());
    }
  }
  function genuine(ev, el) {
    if (!ev.isTrusted || !host.isConnected || host.getAttribute("style") !== HOST_STYLE) return false;
    if (performance.now() - (settledAt.get(el) || 0) < SETTLE_MS) return false;
    for (let n = host; n; n = n.parentElement) {
      const cs = getComputedStyle(n);
      if (cs.opacity !== "1" || cs.visibility === "hidden" || cs.display === "none") return false;
    }
    return io ? seen.get(el) === true : true;
  }
  const BLOCKED = "Magellan's button was hidden or covered by the page, so the click was ignored. Use the Magellan toolbar icon instead.";

  function mount() {
    if (host.getAttribute("style") !== HOST_STYLE) host.setAttribute("style", HOST_STYLE);
    if (!host.isConnected) (document.documentElement || document.body).appendChild(host);
  }

  function place() {
    if (!target || !target.isConnected || !visible(target)) return hide();
    const r = target.getBoundingClientRect();
    showAs(btn, "flex");
    moveTo(btn, Math.max(2, r.top + (r.height - 24) / 2) + "px", Math.min(window.innerWidth - 28, Math.max(2, r.right - 30)) + "px");
    if (menu.style.display === "block") {
      moveTo(menu, Math.min(window.innerHeight - 20, r.bottom + 4) + "px", Math.max(4, Math.min(window.innerWidth - 350, r.left)) + "px");
    }
  }
  function hide() { showAs(btn, "none"); showAs(menu, "none"); }

  function eligible(el) { return el instanceof HTMLInputElement && (isPassword(el) || isOtp(el) || isUserField(el)) && visible(el); }

  document.addEventListener("focusin", (e) => {
    if (eligible(e.target)) { mount(); target = e.target; place(); } else if (!host.contains(e.target)) { target = null; hide(); }
  }, true);
  window.addEventListener("scroll", () => target && place(), true);
  window.addEventListener("resize", () => target && place(), true);
  document.addEventListener("mousedown", (e) => { if (e.target !== host) showAs(menu, "none"); }, true);

  function header() {
    const h = document.createElement("div");
    h.className = "head";
    const i = document.createElement("i");
    i.innerHTML = MARK;
    h.append(i, document.createTextNode("Magellan"));
    menu.appendChild(h);
  }
  function note(text) { menu.innerHTML = ""; header(); const d = document.createElement("div"); d.className = "note"; d.textContent = text; menu.appendChild(d); }

  function addItem(title, sub, cls, handler) {
    const d = document.createElement("div");
    d.className = "item" + (cls ? " " + cls : "");
    const av = document.createElement("div");
    av.className = "av";
    av.textContent = cls === "gen" ? "+" : ([...title][0] || "?").toUpperCase();
    const tx = document.createElement("div");
    tx.className = "tx";
    const b = document.createElement("b");
    b.textContent = title;
    tx.appendChild(b);
    if (sub) { const s = document.createElement("span"); s.textContent = sub; tx.appendChild(s); }
    d.append(av, tx);
    d.addEventListener("click", (ev) => {
      if (!ev.isTrusted) return; // synthetic clicks from page scripts are ignored
      if (!genuine(ev, menu)) { note(BLOCKED); return; }
      handler();
    });
    menu.appendChild(d);
  }

  btn.addEventListener("mousedown", (e) => e.preventDefault()); // keep focus in the page field
  btn.addEventListener("click", async (ev) => {
    if (!ev.isTrusted || busy || !target) return; // synthetic clicks from page scripts are ignored
    if (!genuine(ev, btn)) {
      showAs(menu, "block");
      note(BLOCKED);
      place();
      return;
    }
    busy = true;
    const anchor = target;
    showAs(menu, "block");
    note("Looking for logins...");
    place();
    const otpMode = isOtp(anchor);
    const q = await send({ type: "query" });
    menu.innerHTML = "";
    header();
    if (q.t === "error") {
      note(q.code === "locked" ? "Magellan is locked. Unlock it, then try again." : q.message);
    } else {
      const items = (q.items || []).filter((i) => !otpMode || i.has_totp);
      if (isPassword(anchor) && isNewPasswordForm(anchor)) {
        addItem("Generate a strong password", "Fills this and the confirmation field", "gen", async () => {
          const g = await send({ type: "generate", length: 24 });
          if (g.t === "generated") {
            for (const p of passwordFields(scopeOf(anchor))) setValue(p, g.password);
            showAs(menu, "none");
          }
        });
      }
      for (const it of items) {
        addItem(it.name, otpMode ? "Fill authenticator code" : it.username || "(no username)", "", async () => {
          const r = await send({ type: "fill", id: it.id });
          showAs(menu, "none");
          if (r.t === "fill") fillCredentials(r, anchor, otpMode);
          else if (r.t === "error") { showAs(menu, "block"); note(r.code === "reprompt" ? "Open Magellan and enter your master password for this item." : r.message); place(); }
        });
      }
      if (!menu.querySelector(".item")) note(otpMode ? "No saved login with an authenticator key for this site." : "No saved login for this site.");
    }
    settledAt.set(menu, performance.now()); // the entries just appeared: ignore a click that was already on its way
    place();
    busy = false;
  });

  // ---------------------------------------------------------------- save-login capture
  let lastSaved = "";
  function captureFrom(el) {
    const scope = el ? scopeOf(el) : document;
    const pws = passwordFields(scope);
    if (!pws.length) return;
    // Signup/change forms: prefer the first non-empty password field; skip if all empty.
    const pw = pws.find((p) => p.value);
    if (!pw || pw.value.length > 4096) return;
    const user = findUsername(scope, pw);
    const username = user ? user.value : "";
    const key = username + "\u0000" + pw.value;
    if (key === lastSaved) return;
    lastSaved = key;
    send({ type: "save", username, password: pw.value }); // the app asks the user before storing anything
  }
  document.addEventListener("submit", (e) => { if (e.isTrusted) captureFrom(e.target instanceof HTMLFormElement ? e.target.querySelector("input[type=password]") || e.target : null); }, true);
  document.addEventListener("keydown", (e) => { if (e.isTrusted && e.key === "Enter" && isPassword(e.target)) captureFrom(e.target); }, true);
  document.addEventListener("click", (e) => {
    if (!e.isTrusted) return;
    const b = e.target instanceof Element ? e.target.closest("button, input[type=submit], [role=button]") : null;
    if (!b) return;
    const form = b.form || b.closest("form");
    const pw = (form || document).querySelector("input[type=password]");
    if (pw && visible(pw) && pw.value) captureFrom(pw);
  }, true);

  // ---------------------------------------------------------------- popup / shortcut delivery
  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (sender.id !== chrome.runtime.id || !msg || msg.type !== "fill-creds") return;
    // The app matched the credentials against msg.origin; never fill them into any other origin.
    if (typeof msg.origin !== "string" || msg.origin !== window.location.origin) return;
    fillCredentials({ username: msg.username || "", password: msg.password || "", totp: msg.totp || null }, document.activeElement, !!msg.onlyTotp);
  });
})();
