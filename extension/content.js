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

  // The Magellan mark (compass-rose star on an ink tile), drawn inline so the page can never block
  // or tamper with a separate image request.
  const MARK = (() => {
    const l = 0.8, s = 0.58, i = 0.135;
    const f = [[0, -l, -i, -i, 1], [0, -l, i, -i, 0], [s, 0, i, -i, 1], [s, 0, i, i, 0], [0, l, i, i, 1], [0, l, -i, i, 0], [-s, 0, -i, i, 1], [-s, 0, -i, -i, 0]];
    const tris = f.map(([ax, ay, bx, by, lit]) => `<path d="M0 0L${ax} ${ay}L${bx} ${by}Z" fill="${lit ? "#f4d28c" : "#c08e3c"}"/>`).join("");
    return `<svg viewBox="-1 -1 2 2" width="100%" height="100%" aria-hidden="true"><rect x="-1" y="-1" width="2" height="2" rx=".44" fill="#0f2b31"/>` +
      `<circle r=".7" fill="none" stroke="#f4d28c" stroke-opacity=".37" stroke-width=".04"/>${tris}<circle r=".105" fill="#0f2b31"/><circle r=".048" fill="#f4d28c"/></svg>`;
  })();

  // Same "ink and brass" / "parchment" palettes as the desktop app.
  root.innerHTML = `
    <style>
      :host { all: initial; }
      * { box-sizing: border-box; font-family: Inter, system-ui, "Segoe UI", sans-serif; }
      .w { --bg: #15232a; --hi: #1d2d35; --border: #34505c; --text: #ece9df; --muted: #98a8ae; --accent: #3fbaa5; --accent-soft: rgba(63,186,165,.16); --brass: #e3b865; --danger: #f2766a; --shadow: rgba(0,0,0,.55); }
      @media (prefers-color-scheme: light) {
        .w { --bg: #fdfcf8; --hi: #eeeadf; --border: #bfb7a2; --text: #172a30; --muted: #566a71; --accent: #14806f; --accent-soft: rgba(20,128,111,.12); --brass: #a8761f; --danger: #c03f2e; --shadow: rgba(23,42,48,.28); }
      }
      .btn { position: fixed; width: 24px; height: 24px; border-radius: 7px; display: none; cursor: pointer; user-select: none;
             box-shadow: 0 0 0 1px rgba(244,210,140,.35), 0 3px 10px rgba(0,0,0,.4); transition: transform .1s; }
      .btn:hover { transform: scale(1.08); }
      .menu { position: fixed; min-width: 270px; max-width: 340px; background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 12px;
              box-shadow: 0 12px 34px var(--shadow); padding: 6px; display: none; font-size: 13px; line-height: 1.35; }
      .head { display: flex; align-items: center; gap: 8px; padding: 4px 8px 8px; margin-bottom: 4px; border-bottom: 1px solid var(--border); color: var(--muted); font-size: 11px; font-weight: 600; letter-spacing: .08em; text-transform: uppercase; }
      .head i { width: 16px; height: 16px; display: block; }
      .item { display: flex; align-items: center; gap: 10px; padding: 7px 8px; border-radius: 8px; cursor: pointer; }
      .item:hover { background: var(--hi); }
      .av { width: 28px; height: 28px; flex: none; border-radius: 8px; display: flex; align-items: center; justify-content: center; font-weight: 600; font-size: 13px; background: var(--accent-soft); color: var(--accent); }
      .tx { min-width: 0; display: flex; flex-direction: column; }
      .tx b { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .tx span { color: var(--muted); font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .gen .tx b { color: var(--accent); }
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
