// Magellan content script (every frame of https / localhost pages).
//
// What it does: recognises login, sign-up, change-password, one-time-code, payment-card and address
// fields; puts the Magellan button in them with a menu of suggestions; fills what the user picks;
// offers to save or update logins after a sign-in; and shows the "Save login?" bar (top frame).
//
// Security:
// * Nothing is ever filled on page load. Every fill follows a trusted user action (a click in our
//   own UI, the toolbar popup, the context menu or a keyboard shortcut).
// * Our UI lives in a CLOSED shadow root: page scripts cannot read or script it. Clicks on it are
//   accepted only if the browser reports it fully visible and unobscured (IntersectionObserver v2),
//   our styling is intact and the control has been on screen and still for a moment, which defeats
//   clickjacking with transparent overlays or controls moved under the cursor.
// * Only fields a person can actually see are filled: hidden, transparent, clipped or off-page
//   "honeypot" fields that a page could use to harvest autofilled data are skipped.
// * The page URL used for matching is the browser's (the background worker reads it from the
//   message sender). Credentials pushed to this frame are dropped unless they were matched for
//   this frame's own origin.
// * Filling a login into a frame embedded by a different site needs an extra confirmation.

(() => {
  if (globalThis.__magellanContent) return;
  globalThis.__magellanContent = true;

  const IS_TOP = window.top === window;
  let alive = true;
  let cfg = null;

  const send = (msg) =>
    new Promise((res) => {
      if (!alive) return res({ t: "error", code: "no_app", message: "Magellan was updated: reload this page." });
      try {
        chrome.runtime.sendMessage(msg, (r) => {
          if (chrome.runtime.lastError) return res({ t: "error", code: "internal", message: "No response." });
          res(r || { t: "error", code: "internal", message: "No response." });
        });
      } catch (_) {
        teardown(); // the extension was reloaded or removed: this script is orphaned
        res({ t: "error", code: "no_app", message: "Magellan was updated: reload this page." });
      }
    });

  // ============================================================================ field detection
  const SKIP_TYPES = new Set(["hidden", "submit", "button", "checkbox", "radio", "file", "image", "reset", "range", "color", "date", "datetime-local", "time", "week"]);
  const AC_IGNORE = new Set(["shipping", "billing", "home", "work", "mobile", "fax", "pager", "webauthn", "on"]);
  const AC_MAP = {
    username: "username", email: "email", "current-password": "password", "new-password": "new-password", "one-time-code": "otp",
    "cc-name": "cc-name", "cc-given-name": "cc-name", "cc-family-name": "cc-name", "cc-number": "cc-number", "cc-exp": "cc-exp",
    "cc-exp-month": "cc-exp-month", "cc-exp-year": "cc-exp-year", "cc-csc": "cc-csc", "cc-type": "cc-type",
    "honorific-prefix": "id-title", name: "id-name", "given-name": "id-first", "additional-name": "id-middle", "family-name": "id-last",
    organization: "id-company", "street-address": "id-address", "address-line1": "id-address1", "address-line2": "id-address2",
    "address-line3": "id-address3", "address-level2": "id-city", "address-level1": "id-state", "postal-code": "id-postal",
    country: "id-country", "country-name": "id-country", tel: "id-phone", "tel-national": "id-phone",
  };
  const RE = {
    otp: /(one.?time|\botp\b|totp|2fa|mfa|two.?(factor|step)|verification.?code|verify.?code|security.?code|auth(entication|enticator)?.?code|passcode|sms.?code|login.?code|\bpin.?code|confirmation.?code)/,
    notOtp: /(cvv|cvc|csc|card|zip|postal|promo|coupon|gift)/,
    ccNumber: /(card.?(number|num|no\b)|cc.?(num|number)|credit.?card|debit.?card|cardnum|ccnum|\bpan\b|numero.?(de.?)?(la.?)?carte|kartennummer)/,
    ccCsc: /(cvv|cvc|csc|cvn|cid\b|card.?(verification|security|code)|security.?code)/,
    ccName: /(card.?holder|cardholder|name.?on.?(the.?)?card|cc.?name|holder.?name|card.?name)/,
    ccExp: /(exp(iry|iration|ires)?(.?date)?|valid.?(thru|through|until)|mm.?.?yy|card.?expir)/,
    month: /(month|\bmm\b|mois|monat)/,
    year: /(year|\byy(yy)?\b|annee|jahr)/,
    current: /(current|old|existing|present)/,
    newpw: /(new|confirm|repeat|retype|again|re.?enter|verify|choose|create|second)/,
    confirm: /(confirm|repeat|retype|again|re.?enter|verify|second)/,
    username: /(user.?name|user.?id|login|log.?in|sign.?in|account|identifier|member|nick|handle|\buser\b|e.?mail|phone|mobile)/,
    email: /(e.?mail|courriel)/,
    search: /(search|query|\bq\b|coupon|promo|voucher|gift.?card|captcha|subscribe|newsletter|comment|message)/,
    first: /(first.?name|given.?name|\bfname\b|forename|vorname|prenom)/,
    middle: /(middle.?name|\bmname\b)/,
    last: /(last.?name|surname|family.?name|\blname\b|nachname)/,
    fullName: /(full.?name|your.?name|^\s*name\s*$|\bname\b)/,
    company: /(company|organi[sz]ation|business|employer|firm)/,
    address2: /(address.?(line)?.?2|addr.?2|apartment|\bapt\b|suite|unit|building|floor)/,
    address3: /(address.?(line)?.?3|addr.?3)/,
    address1: /(address.?(line)?.?1|addr.?1|street|address|adresse|strasse)/,
    city: /(city|town|locality|suburb|ville|stadt|ort\b)/,
    state: /(state|province|region|county|prefecture|district)/,
    postal: /(zip|postal|post.?code|postcode|plz|pin.?code)/,
    country: /(country|nation|pays|land\b)/,
    phone: /(phone|mobile|\btel\b|telephone|cell)/,
    title: /(^|\b)(title|salutation|prefix|honorific)(\b|$)/,
    signup: /(sign.?up|register|registration|create.?(an.?)?account|join|get.?started|new.?account)/,
    submit: /(log.?in|sign.?in|sign.?on|sign.?up|register|continue|next|submit|save|change|update|create|join|verify|confirm|proceed|enter|go\b|weiter|anmelden|connexion|entrar|iniciar)/,
  };

  const lower = (s) => String(s || "").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase();

  function rootOf(el) {
    const r = el.getRootNode && el.getRootNode();
    return r && r.getElementById ? r : document;
  }
  function labelText(el) {
    let t = "";
    try {
      if (el.labels) for (const l of el.labels) t += " " + l.textContent;
      const by = el.getAttribute("aria-labelledby");
      if (by) for (const id of by.split(/\s+/).slice(0, 4)) { const n = rootOf(el).getElementById(id); if (n) t += " " + n.textContent; }
      if (!t.trim()) {
        // Unlabelled inputs: the nearest preceding text in the same small container.
        const p = el.parentElement;
        if (p && p.children.length <= 4) t += " " + (p.textContent || "");
      }
    } catch (_) {}
    return t.slice(0, 160);
  }
  const hintCache = new WeakMap();
  function hint(el) {
    let h = hintCache.get(el);
    if (h !== undefined) return h;
    const a = (n) => el.getAttribute(n) || "";
    h = lower([a("name"), a("id"), a("placeholder"), a("aria-label"), a("title"), a("data-testid"), a("data-test"), a("formcontrolname"), labelText(el)].join(" ")).replace(/[_\-.\[\]:]+/g, " ");
    hintCache.set(el, h);
    return h;
  }
  function acToken(el) {
    const toks = (el.getAttribute("autocomplete") || "").toLowerCase().trim().split(/\s+/).filter((t) => t && !t.startsWith("section-") && !AC_IGNORE.has(t));
    return toks[toks.length - 1] || "";
  }

  function classify(el) {
    if (el instanceof HTMLSelectElement) {
      const ac = acToken(el);
      if (AC_MAP[ac]) return AC_MAP[ac];
      const h = hint(el);
      if (RE.ccExp.test(h) || RE.month.test(h) || RE.year.test(h)) {
        if (RE.year.test(h)) return "cc-exp-year";
        if (RE.month.test(h)) return "cc-exp-month";
      }
      if (RE.country.test(h)) return "id-country";
      if (RE.state.test(h)) return "id-state";
      if (RE.title.test(h)) return "id-title";
      if (/(card.?type|brand)/.test(h)) return "cc-type";
      return null;
    }
    if (el instanceof HTMLTextAreaElement) {
      const ac = acToken(el);
      return ac === "street-address" || (RE.address1.test(hint(el)) && !RE.search.test(hint(el))) ? "id-address" : null;
    }
    if (!(el instanceof HTMLInputElement) || SKIP_TYPES.has(el.type)) return null;
    const ac = acToken(el);
    const h = hint(el);
    if (el.type === "password") {
      if (ac === "one-time-code" || (RE.otp.test(h) && !/pass.?word/.test(h))) return "otp";
      if (ac === "new-password") return "new-password";
      if (ac === "current-password") return "password";
      if (RE.ccCsc.test(h) && !/pass.?word/.test(h)) return "cc-csc";
      if (RE.newpw.test(h) && !RE.current.test(h)) return "new-password";
      return "password";
    }
    if (AC_MAP[ac]) return AC_MAP[ac];
    if (el.type === "search" || el.getAttribute("role") === "searchbox" || el.getAttribute("role") === "combobox" && !RE.country.test(h)) return null;
    if (RE.otp.test(h) && !RE.notOtp.test(h)) return "otp";
    if (RE.ccNumber.test(h)) return "cc-number";
    if (RE.ccCsc.test(h)) return "cc-csc";
    if (RE.ccName.test(h)) return "cc-name";
    if (RE.ccExp.test(h)) return RE.year.test(h) && !RE.month.test(h) ? "cc-exp-year" : RE.month.test(h) && !RE.year.test(h) ? "cc-exp-month" : "cc-exp";
    if (RE.search.test(h) && !RE.username.test(h)) return null;
    if (el.type === "email" || RE.email.test(h)) return "email";
    if (RE.username.test(h) && !RE.phone.test(h)) return "username";
    if (RE.first.test(h)) return "id-first";
    if (RE.middle.test(h)) return "id-middle";
    if (RE.last.test(h)) return "id-last";
    if (RE.company.test(h)) return "id-company";
    if (RE.address3.test(h)) return "id-address3";
    if (RE.address2.test(h)) return "id-address2";
    if (RE.address1.test(h)) return "id-address1";
    if (RE.city.test(h)) return "id-city";
    if (RE.postal.test(h)) return "id-postal";
    if (RE.state.test(h)) return "id-state";
    if (RE.country.test(h)) return "id-country";
    if (el.type === "tel" || RE.phone.test(h)) return "id-phone";
    if (RE.fullName.test(h)) return "id-name";
    if (el.type === "text" || el.type === "" || el.type === "number") return "text";
    return null;
  }

  // A person can see it: rendered, not transparent, not clipped away, not parked off the page.
  function visible(el) {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 6 || r.height < 6) return false;
    if (r.right + window.scrollX <= 0 || r.bottom + window.scrollY <= 0) return false;
    if (r.left >= Math.max(document.documentElement.scrollWidth, window.innerWidth) + 50) return false;
    if (el.checkVisibility && !el.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) return false;
    const cs = getComputedStyle(el);
    if (cs.visibility !== "visible" || cs.display === "none" || parseFloat(cs.opacity) < 0.1) return false;
    if (cs.clipPath && /inset\(\s*(4\d|50|[5-9]\d|100)%/.test(cs.clipPath)) return false;
    if (cs.clip && /rect\(\s*0(px)?[ ,]+0(px)?[ ,]+0(px)?[ ,]+0(px)?\s*\)/.test(cs.clip)) return false;
    if (parseFloat(cs.fontSize) < 2 && el.type !== "password") return false;
    return true;
  }
  const editable = (el) => el && !el.disabled && !(el.readOnly && !(el instanceof HTMLSelectElement));
  const usable = (el) => editable(el) && visible(el);

  // Inputs below `root`, including inside open shadow roots, in document order.
  function deepInputs(root, cap = 400) {
    const out = [];
    const walk = (r, depth) => {
      if (out.length >= cap || depth > 6) return;
      let nodes;
      try { nodes = r.querySelectorAll("input, select, textarea, *"); } catch (_) { return; }
      for (const n of nodes) {
        if (out.length >= cap) return;
        if (n instanceof HTMLInputElement || n instanceof HTMLSelectElement || n instanceof HTMLTextAreaElement) out.push(n);
        else if (n.shadowRoot && n.shadowRoot.mode === "open") walk(n.shadowRoot, depth + 1);
      }
    };
    walk(root, 0);
    return out;
  }
  const parentOf = (n) => n.parentElement || (n.parentNode && n.parentNode.host) || null;

  // The form-like container a field belongs to: its <form>, else the smallest ancestor that holds
  // other inputs (single-page apps often have no <form> at all).
  function scopeOf(el) {
    if (el.form) return el.form;
    let n = parentOf(el);
    for (let depth = 0; n && n !== document.body && n !== document.documentElement && depth < 12; depth++, n = parentOf(n)) {
      if (n.matches && n.matches("form, [role=form], dialog, [role=dialog]")) return n;
      const count = deepInputs(n, 40).filter((i) => i !== el && !SKIP_TYPES.has(i.type) && visible(i)).length;
      if (count >= 1 && (count >= 3 || deepInputs(n, 40).some((i) => i.type === "password"))) return n;
    }
    return document.body || document.documentElement;
  }

  const before = (a, b) => !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);

  // Login / sign-up / change-password structure of a scope.
  function analyzeLogin(scope) {
    const inputs = deepInputs(scope).filter(usable);
    const pws = inputs.filter((i) => i.type === "password" && classify(i) !== "otp" && classify(i) !== "cc-csc");
    let current = [], fresh = [];
    for (const p of pws) (classify(p) === "new-password" ? fresh : current).push(p);
    if (!fresh.length && current.length >= 2) {
      const h0 = hint(current[0]);
      if (current.length >= 3 || RE.current.test(h0)) { fresh = current.slice(1); current = current.slice(0, 1); }
      else { fresh = current; current = []; } // two plain password fields: new + confirm (sign-up)
    } else if (!fresh.length && current.length === 1 && isSignup(scope) && !RE.current.test(hint(current[0]))) {
      fresh = current; current = [];
    } else if (
      current.length === 1 && fresh.length &&
      acToken(current[0]) !== "current-password" && !RE.current.test(hint(current[0])) &&
      fresh.every((f) => before(current[0], f) && RE.confirm.test(hint(f)))
    ) {
      // "Password" followed only by "Confirm password": both are the new password (sign-up). A
      // change form names its second field "new", not "confirm", so it keeps its current field.
      fresh = [current[0], ...fresh]; current = [];
    }
    const firstPw = pws[0] || null;
    const texts = inputs.filter((i) => i instanceof HTMLInputElement && i.type !== "password" && ["username", "email", "id-phone", "text"].includes(classify(i)));
    let username = null;
    const cands = firstPw ? texts.filter((t) => before(t, firstPw)) : texts;
    const ranked = (list) => list.find((t) => ["username"].includes(classify(t)) && acToken(t) === "username") || list.filter((t) => ["username", "email"].includes(classify(t))).pop() || list.filter((t) => classify(t) === "id-phone").pop() || (firstPw ? list[list.length - 1] : null);
    username = ranked(cands) || null;
    return { username, current, fresh, all: pws };
  }
  function isSignup(scope) {
    const text = lower((scope.getAttribute && (scope.getAttribute("id") + " " + scope.getAttribute("name") + " " + scope.getAttribute("action") + " " + scope.getAttribute("class"))) || "");
    const buttons = [...(scope.querySelectorAll ? scope.querySelectorAll("button, input[type=submit]") : [])].slice(0, 6).map((b) => lower(b.textContent || b.value)).join(" ");
    return RE.signup.test(text + " " + buttons) && !/(log.?in|sign.?in)\b/.test(buttons);
  }

  // What kind of menu a focused field gets, or null.
  function contextOf(el) {
    const role = classify(el);
    if (!role) return null;
    if (role === "otp") return { mode: "otp", role };
    if (role === "password" || role === "new-password") {
      const fresh = role === "new-password" || analyzeLogin(scopeOf(el)).fresh.includes(el);
      return fresh ? { mode: "login", role: "new-password", generate: true } : { mode: "login", role };
    }
    if (role.startsWith("cc-")) return role === "cc-type" ? null : { mode: "card", role };
    const scope = scopeOf(el);
    const login = analyzeLogin(scope);
    if (login.all.length) {
      if (login.username === el) return { mode: "login", role: "username" };
      if (role === "username" || role === "email") return { mode: "login", role: "username" };
    } else if (role === "username" || (role === "email" && looksLikeLoginStep(scope, el))) {
      return { mode: "login", role: "username" }; // username-first sign-in (password on the next step)
    }
    if (role.startsWith("id-") || role === "email" || role === "username") {
      const idFields = deepInputs(scope).filter((i) => usable(i) && /^(id-|email$)/.test(classify(i) || "")).length;
      if (idFields >= 3 || (acToken(el) && AC_MAP[acToken(el)])) return { mode: "identity", role };
    }
    return null;
  }
  function looksLikeLoginStep(scope, el) {
    const others = deepInputs(scope).filter((i) => i !== el && usable(i) && i instanceof HTMLInputElement);
    if (others.length > 2) return false;
    const ac = acToken(el);
    return ac === "username" || /(log.?in|sign.?in|identifier|continue|next)/.test(lower(document.title + " " + location.pathname + " " + hint(el)));
  }

  // ============================================================================ filling
  let filling = false; // our own focus changes while filling must not reopen menus
  const nativeSetter = (el) => Object.getOwnPropertyDescriptor(el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype, "value").set;

  function setValue(el, value) {
    if (!el || value === undefined || value === null) return false;
    value = String(value);
    if (el instanceof HTMLSelectElement) return selectValue(el, [value]);
    try {
      el.focus({ preventScroll: true });
      el.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true, composed: true, key: "Unidentified" }));
      nativeSetter(el).call(el, value); // the prototype setter keeps React's value tracker honest
      el.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText", data: value }));
      el.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true, composed: true, key: "Unidentified" }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      flash(el);
      return true;
    } catch (_) {
      return false;
    }
  }
  function selectValue(sel, wants) {
    const opts = [...sel.options];
    const norm = (s) => lower(s).replace(/[^a-z0-9]/g, "");
    for (const w of wants.map(norm).filter(Boolean)) {
      const hit = opts.find((o) => norm(o.value) === w || norm(o.textContent) === w) || (w.length >= 3 && opts.find((o) => norm(o.textContent).startsWith(w)));
      if (hit) {
        sel.focus({ preventScroll: true });
        sel.value = hit.value;
        sel.dispatchEvent(new Event("input", { bubbles: true }));
        sel.dispatchEvent(new Event("change", { bubbles: true }));
        flash(sel);
        return true;
      }
    }
    return false;
  }
  function finish(anchor) {
    const filled = flashes.size;
    if (anchor && anchor.isConnected) try { anchor.focus({ preventScroll: true }); } catch (_) {}
    setTimeout(() => { filling = false; }, 50);
    return filled;
  }

  // Split one-time-code boxes (one digit per input) after `first`.
  function otpBoxes(first) {
    if (!(first instanceof HTMLInputElement) || first.maxLength !== 1) return [first];
    const scope = scopeOf(first);
    const all = deepInputs(scope).filter((i) => usable(i) && i instanceof HTMLInputElement && i.maxLength === 1 && !["checkbox", "radio"].includes(i.type));
    const start = all.indexOf(first);
    return start < 0 ? [first] : all.slice(start, start + 8);
  }
  function fillOtp(el, code) {
    const boxes = otpBoxes(el);
    if (boxes.length > 1) {
      [...code].forEach((ch, i) => boxes[i] && setValue(boxes[i], ch));
      return true;
    }
    return setValue(el, code);
  }

  function bestLoginScope(anchor) {
    if (anchor && anchor.isConnected && contextOf(anchor)) return scopeOf(anchor);
    const pws = deepInputs(document).filter((i) => i.type === "password" && usable(i));
    const pw = pws.find((p) => classify(p) === "password") || pws[0];
    if (pw) return scopeOf(pw);
    const user = deepInputs(document).find((i) => usable(i) && i instanceof HTMLInputElement && ["username", "email"].includes(classify(i)));
    return user ? scopeOf(user) : null;
  }

  function fillLogin(creds, anchor, onlyTotp) {
    filling = true;
    flashes.clear();
    const focused = anchor && anchor.isConnected ? anchor : deepActive();
    if (creds.totp && (onlyTotp || (focused && classify(focused) === "otp"))) {
      const otp = focused && classify(focused) === "otp" && usable(focused) ? focused : deepInputs(document).find((i) => usable(i) && classify(i) === "otp");
      if (otp) { fillOtp(otp, creds.totp); finish(otp); return true; }
      if (onlyTotp) { finish(null); return false; }
    }
    const scope = bestLoginScope(focused);
    if (!scope) { finish(null); return false; }
    const f = analyzeLogin(scope);
    let user = f.username;
    if (!user && focused && ["username", "email"].includes(classify(focused))) user = focused;
    if (user && creds.username) setValue(user, creds.username);
    const pw = f.current[0] || (f.fresh.length === 1 ? f.fresh[0] : null);
    if (pw && creds.password) setValue(pw, creds.password);
    return finish(focused && focused.isConnected ? focused : pw || user) > 0;
  }

  function fillGenerated(password, anchor) {
    filling = true;
    flashes.clear();
    const focused = anchor && anchor.isConnected ? anchor : deepActive();
    const scope = focused && focused.type === "password" ? scopeOf(focused) : bestLoginScope(null) || document;
    const f = analyzeLogin(scope);
    let targets = f.fresh.length ? f.fresh : focused && focused.type === "password" && usable(focused) ? [focused] : f.all.length === 1 ? f.all : [];
    targets.forEach((p) => setValue(p, password));
    return finish(focused || targets[0]) > 0;
  }

  function cardScope(anchor) {
    if (anchor && anchor.isConnected && classify(anchor) && classify(anchor).startsWith("cc-")) return scopeOf(anchor);
    const num = deepInputs(document).find((i) => usable(i) && classify(i) === "cc-number");
    return num ? scopeOf(num) : null;
  }
  function fillCard(c, anchor) {
    const scope = cardScope(anchor);
    if (!scope) return false;
    filling = true;
    flashes.clear();
    const month = String(c.exp_month || "").replace(/\D/g, "");
    const mm = month ? month.padStart(2, "0").slice(-2) : "";
    const yyyy = (() => { const y = String(c.exp_year || "").replace(/\D/g, ""); return y.length === 2 ? "20" + y : y; })();
    const fields = deepInputs(scope).filter(usable);
    for (const el of fields) {
      const role = classify(el);
      if (!role || !role.startsWith("cc-")) continue;
      if (role === "cc-name") setValue(el, c.holder);
      else if (role === "cc-number") setValue(el, c.number);
      else if (role === "cc-csc") setValue(el, c.code);
      else if (role === "cc-type") selectValue(el, [c.brand]);
      else if (role === "cc-exp-month" && mm) el instanceof HTMLSelectElement ? selectValue(el, [mm, String(Number(mm)), monthName(mm)]) : setValue(el, mm);
      else if (role === "cc-exp-year" && yyyy) {
        if (el instanceof HTMLSelectElement) selectValue(el, [yyyy, yyyy.slice(2)]);
        else setValue(el, el.maxLength === 2 || /\byy\b/i.test(el.placeholder || "") && !/yyyy/i.test(el.placeholder || "") ? yyyy.slice(2) : yyyy);
      } else if (role === "cc-exp" && mm && yyyy) {
        const ph = (el.placeholder || "").toLowerCase();
        const long = /yyyy/.test(ph) || el.maxLength >= 7 && el.maxLength < 10;
        const sep = /\s\/\s/.test(ph) ? " / " : ph.includes("-") ? "-" : "/";
        setValue(el, mm + sep + (long ? yyyy : yyyy.slice(2)));
      }
    }
    return finish(anchor) > 0;
  }
  const MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];
  const monthName = (mm) => MONTHS[Number(mm) - 1] || "";

  function identityScope(anchor) {
    if (anchor && anchor.isConnected && contextOf(anchor) && contextOf(anchor).mode === "identity") return scopeOf(anchor);
    const f = deepInputs(document).find((i) => usable(i) && /^id-(first|last|name|address|address1|postal|city)$/.test(classify(i) || ""));
    return f ? scopeOf(f) : null;
  }
  function fillIdentity(d, anchor) {
    const scope = identityScope(anchor);
    if (!scope) return false;
    filling = true;
    flashes.clear();
    const full = [d.first_name, d.middle_name, d.last_name].filter(Boolean).join(" ");
    const street = [d.address1, d.address2, d.address3].filter(Boolean).join(", ");
    for (const el of deepInputs(scope).filter(usable)) {
      const role = classify(el);
      const v = {
        "id-first": d.first_name, "id-middle": d.middle_name, "id-last": d.last_name, "id-name": full, "id-company": d.company,
        email: d.email, username: d.username || d.email, "id-phone": d.phone, "id-address": el instanceof HTMLTextAreaElement ? [d.address1, d.address2, d.address3].filter(Boolean).join("\n") : street,
        "id-address1": d.address1, "id-address2": d.address2, "id-address3": d.address3, "id-city": d.city, "id-postal": d.postal_code,
      }[role];
      if (role === "id-state" || role === "id-country" || role === "id-title") {
        const want = role === "id-state" ? d.state : role === "id-country" ? d.country : d.title;
        if (want) el instanceof HTMLSelectElement ? selectValue(el, [want]) : setValue(el, want);
      } else if (v) setValue(el, v);
    }
    return finish(anchor) > 0;
  }

  function deepActive() {
    let a = document.activeElement;
    while (a && a.shadowRoot && a.shadowRoot.activeElement) a = a.shadowRoot.activeElement;
    return a;
  }

  // ============================================================================ overlay (closed shadow DOM)
  const HOST_STYLE = "all: initial !important; position: fixed !important; z-index: 2147483647 !important; top: 0 !important; left: 0 !important; width: 0 !important; height: 0 !important; display: block !important;";
  const host = document.createElement("div"); // a plain div: a page cannot pre-register it as a custom element
  host.setAttribute("style", HOST_STYLE);
  const root = host.attachShadow({ mode: "closed" });

  // The Magellan crest (pixel-art vault dial with a green keyhole) - the app's logo, drawn inline so
  // the page can never block or tamper with an image request.
  const CREST = '<svg viewBox="0 0 20 20" shape-rendering="crispEdges" aria-hidden="true"><rect width="20" height="20" rx="1.6" fill="#050505"/><rect x=".5" y=".5" width="19" height="19" rx="1.2" fill="none" stroke="#4a4a4a" stroke-width="1" vector-effect="non-scaling-stroke"/><g fill="#ffffff"><rect x="3" y="2" width="1" height="1"/><rect x="16" y="2" width="1" height="1"/><rect x="3" y="3" width="2" height="1"/><rect x="15" y="3" width="2" height="1"/><rect x="4" y="4" width="2" height="1"/><rect x="14" y="4" width="2" height="1"/><rect x="4" y="5" width="3" height="1"/><rect x="13" y="5" width="3" height="1"/></g><g fill="#c4c4c4"><rect x="5" y="6" width="10" height="1"/><rect x="5" y="7" width="2" height="1"/><rect x="13" y="7" width="2" height="1"/><rect x="4" y="8" width="2" height="1"/><rect x="14" y="8" width="2" height="1"/><rect x="4" y="9" width="1" height="1"/><rect x="15" y="9" width="1" height="1"/><rect x="3" y="10" width="2" height="1"/><rect x="15" y="10" width="2" height="1"/><rect x="3" y="11" width="1" height="1"/><rect x="16" y="11" width="1" height="1"/><rect x="3" y="12" width="1" height="1"/><rect x="16" y="12" width="1" height="1"/><rect x="3" y="13" width="2" height="1"/><rect x="15" y="13" width="2" height="1"/><rect x="4" y="14" width="1" height="1"/><rect x="15" y="14" width="1" height="1"/><rect x="4" y="15" width="2" height="1"/><rect x="14" y="15" width="2" height="1"/><rect x="5" y="16" width="2" height="1"/><rect x="13" y="16" width="2" height="1"/><rect x="7" y="17" width="6" height="1"/></g><g fill="#4dff88" class="key"><rect x="9" y="10" width="2" height="1"/><rect x="8" y="11" width="4" height="1"/><rect x="8" y="12" width="4" height="1"/><rect x="9" y="13" width="2" height="1"/><rect x="9" y="14" width="2" height="1"/><rect x="9" y="15" width="2" height="1"/></g></svg>';
  const ICON = {
    key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M15 8l2 2"/></svg>',
    lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><rect x="5" y="11" width="14" height="10"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
    refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="square"><path d="M20 11a8 8 0 0 0-14.5-4.4L4 8"/><path d="M4 4v4h4"/><path d="M4 13a8 8 0 0 0 14.5 4.4L20 16"/><path d="M20 20v-4h-4"/></svg>',
    card: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><rect x="3" y="5" width="18" height="14"/><path d="M3 10h18M7 15h4"/></svg>',
    person: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><circle cx="12" cy="8" r="4"/><path d="M4 21c1-4 4.5-6 8-6s7 2 8 6"/></svg>',
    clock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
    warn: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><path d="M12 3 2 21h20z"/><path d="M12 10v5M12 18v.5"/></svg>',
    close: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="square"><path d="M6 6l12 12M18 6 6 18"/></svg>',
    check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="square"><path d="M4 12l5 5L20 6"/></svg>',
    app: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><path d="M14 4h6v6M20 4l-9 9M18 14v6H4V6h6"/></svg>',
  };

  root.innerHTML = `
    <style>
      :host { all: initial; }
      * { box-sizing: border-box; font-family: Inter, "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif; }
      .w { --bg: #0b0b0b; --bg2: #111; --hi: #1c1c1c; --border: #2e2e2e; --border2: #4a4a4a; --text: #f0f0f0; --muted: #9a9a9a; --faint: #5c5c5c;
           --ink: #f0f0f0; --on-ink: #050505; --venom: #4dff88; --venom-soft: rgba(77,255,136,.12); --warn: #ffb02e; --warn-soft: rgba(255,176,46,.12);
           --danger: #ff4747; --shadow: 0 18px 44px rgba(0,0,0,.55), 0 2px 8px rgba(0,0,0,.4); --mono: "JetBrains Mono", "Cascadia Mono", ui-monospace, Consolas, monospace;
           --ease: cubic-bezier(.22,1,.36,1); color: var(--text); font-size: 13px; line-height: 1.35; }
      @media (prefers-color-scheme: light) {
        .w { --bg: #f7f7f4; --bg2: #efefeb; --hi: #e3e3de; --border: #d0d0ca; --border2: #8f8f88; --text: #0d0d0d; --muted: #55554f; --faint: #8d8d87;
             --ink: #0d0d0d; --on-ink: #f7f7f4; --venom: #0a8f3f; --venom-soft: rgba(10,143,63,.10); --warn: #a35a00; --warn-soft: rgba(163,90,0,.10);
             --shadow: 0 18px 44px rgba(0,0,0,.18), 0 2px 8px rgba(0,0,0,.10); }
      }
      svg { display: block; width: 100%; height: 100%; }

      /* ---- field button: the crest, with a count or a lock marker */
      .fbtn { position: fixed; width: 22px; height: 22px; padding: 0; margin: 0; border: 0; background: none; display: none; cursor: pointer; user-select: none;
              image-rendering: pixelated; border-radius: 3px; box-shadow: 0 0 0 1px rgba(255,255,255,.22), 0 2px 8px rgba(0,0,0,.35);
              transition: transform .16s var(--ease), box-shadow .16s; animation: pop .22s var(--ease); }
      .fbtn:hover { transform: translateY(-1px) scale(1.06); box-shadow: 0 0 0 1px var(--venom), 0 4px 12px rgba(0,0,0,.45); }
      .fbtn.open { box-shadow: 0 0 0 1.5px var(--venom), 0 0 10px rgba(77,255,136,.35); }
      .fbtn .cnt { position: absolute; right: -6px; top: -6px; min-width: 13px; height: 13px; padding: 0 3px; display: none; align-items: center; justify-content: center;
                   font: 700 9px/1 var(--mono); color: #050505; background: #4dff88; box-shadow: 0 0 0 1.5px #050505; }
      .fbtn .cnt.lock { background: #ffb02e; min-width: 9px; width: 9px; height: 9px; padding: 0; right: -3px; top: -3px; }
      .fbtn .cnt.on { display: flex; }
      .fbtn .key { animation: key 2.4s steps(6) infinite; }
      @keyframes key { 50% { opacity: .5; } }
      @keyframes pop { from { transform: scale(.6); opacity: 0; } }

      /* ---- menu */
      .menu { position: fixed; width: 320px; max-height: 360px; display: none; flex-direction: column; background: var(--bg); border: 1px solid var(--border2);
              box-shadow: var(--shadow); animation: drop .2s var(--ease); overflow: hidden; }
      .menu.up { animation-name: rise; }
      @keyframes drop { from { opacity: 0; transform: translateY(-6px); } }
      @keyframes rise { from { opacity: 0; transform: translateY(6px); } }
      .head { display: flex; align-items: center; gap: 8px; padding: 8px 10px; border-bottom: 1px solid var(--border);
              background: linear-gradient(var(--bg2), var(--bg2)); }
      .head .crest { width: 18px; height: 18px; flex: none; image-rendering: pixelated; }
      .head .brand { font: 600 10px/1 var(--mono); letter-spacing: .18em; text-transform: uppercase; }
      .head .site { margin-left: auto; min-width: 0; max-width: 170px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font: 10px/1 var(--mono); color: var(--muted); letter-spacing: .04em; }
      .head .led { width: 6px; height: 6px; flex: none; background: var(--venom); box-shadow: 0 0 6px var(--venom); }
      .head .led.warn { background: var(--warn); box-shadow: 0 0 6px var(--warn); }
      .head .led.off { background: var(--faint); box-shadow: none; }
      .warnline { display: flex; gap: 8px; align-items: flex-start; padding: 8px 10px; font-size: 12px; color: var(--warn); background: var(--warn-soft); border-bottom: 1px solid var(--border); }
      .warnline i { width: 14px; height: 14px; flex: none; margin-top: 1px; }
      .list { overflow-y: auto; padding: 4px; scrollbar-width: thin; }
      .item { position: relative; display: flex; align-items: center; gap: 10px; width: 100%; padding: 7px 8px; border: 0; background: none; color: inherit; font: inherit; text-align: left; cursor: pointer;
              background: linear-gradient(var(--hi), var(--hi)) left / 0% 100% no-repeat; transition: background-size .18s var(--ease); }
      .item.active, .item:hover { background-size: 100% 100%; }
      .item.active::before { content: ""; position: absolute; left: 0; top: 6px; bottom: 6px; width: 2px; background: var(--venom); }
      .item.dis { cursor: default; opacity: .62; }
      .av { width: 30px; height: 30px; flex: none; display: flex; align-items: center; justify-content: center; font-weight: 600; font-size: 13px; border: 1px solid var(--border2); color: var(--text); background: var(--bg2); }
      .av i { width: 16px; height: 16px; }
      .av.gen { background: var(--ink); color: var(--on-ink); border-color: var(--ink); }
      .tx { min-width: 0; flex: 1; display: flex; flex-direction: column; gap: 1px; }
      .tx b { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .tx span { color: var(--muted); font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .tx .pw { font: 12px var(--mono); color: var(--text); letter-spacing: .02em; }
      .tx .pw .d { color: #5fb3ff; } .tx .pw .s { color: var(--venom); }
      .tag { flex: none; font: 9px/1 var(--mono); letter-spacing: .12em; text-transform: uppercase; padding: 3px 5px; border: 1px solid var(--border2); color: var(--muted); }
      .tag.v { color: var(--venom); border-color: color-mix(in srgb, var(--venom) 50%, transparent); }
      .ibtn { flex: none; width: 26px; height: 26px; padding: 5px; border: 1px solid transparent; background: none; color: var(--muted); cursor: pointer; }
      .ibtn:hover { color: var(--text); border-color: var(--border2); }
      .kbd { flex: none; font: 9px/1 var(--mono); color: var(--faint); letter-spacing: .1em; }
      .item:not(.active) .kbd { visibility: hidden; }
      .note { display: flex; gap: 10px; align-items: center; padding: 12px 10px; color: var(--muted); font-size: 12.5px; }
      .note i { width: 18px; height: 18px; flex: none; color: var(--text); }
      .note.warn i { color: var(--warn); }
      .note b { display: block; color: var(--text); font-weight: 600; }
      .foot { display: flex; align-items: center; gap: 6px; padding: 6px 8px; border-top: 1px solid var(--border); background: var(--bg2); }
      .foot .hint { font: 9.5px/1 var(--mono); letter-spacing: .08em; color: var(--faint); text-transform: uppercase; }
      .lbtn { margin-left: auto; display: inline-flex; align-items: center; gap: 6px; padding: 6px 9px; border: 1px solid var(--border2); background: none; color: var(--text);
              font: 600 10px/1 var(--mono); letter-spacing: .12em; text-transform: uppercase; cursor: pointer; }
      .lbtn i { width: 12px; height: 12px; }
      .lbtn:hover { border-color: var(--text); background: var(--hi); }
      .lbtn.primary { background: var(--ink); color: var(--on-ink); border-color: var(--ink); }
      .lbtn.primary:hover { background: color-mix(in srgb, var(--ink) 85%, var(--venom)); }
      .spin { width: 14px; height: 14px; border: 2px solid var(--border2); border-top-color: var(--venom); border-radius: 50%; animation: spin .7s linear infinite; flex: none; }
      @keyframes spin { to { transform: rotate(360deg); } }

      /* ---- save bar (top frame) */
      .bar { position: fixed; top: 14px; right: 14px; width: 370px; display: none; background: var(--bg); border: 1px solid var(--border2); box-shadow: var(--shadow); animation: slide .32s var(--ease); }
      @keyframes slide { from { opacity: 0; transform: translateX(16px); } }
      .bar .top { display: flex; gap: 12px; align-items: flex-start; padding: 14px 14px 10px; }
      .bar .crest { width: 34px; height: 34px; flex: none; image-rendering: pixelated; }
      .bar .t { min-width: 0; flex: 1; }
      .bar .t b { display: block; font-weight: 600; font-size: 14px; margin-bottom: 2px; }
      .bar .t span { display: block; color: var(--muted); font-size: 12.5px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .bar .t span.m { font: 11px var(--mono); color: var(--faint); letter-spacing: .04em; }
      .bar .x { width: 24px; height: 24px; padding: 5px; border: 0; background: none; color: var(--muted); cursor: pointer; flex: none; }
      .bar .x:hover { color: var(--text); }
      .bar .acts { display: flex; gap: 8px; justify-content: flex-end; padding: 0 14px 14px; }
      .bar .acts .lbtn { margin: 0; padding: 8px 12px; }
      .bar .acts .lbtn.ghost { border-color: transparent; color: var(--muted); margin-right: auto; padding-left: 0; }
      .bar .acts .lbtn.ghost:hover { color: var(--text); background: none; }
      .bar .msg { padding: 0 14px 12px; font-size: 12px; color: var(--warn); }
      .bar .ttl { height: 2px; background: var(--venom); transform-origin: left; animation: ttl linear forwards; }
      @keyframes ttl { to { transform: scaleX(0); } }
      .bar.done .top b { color: var(--venom); }

      /* ---- toast and fill flash */
      .toast { position: fixed; display: none; align-items: center; gap: 8px; padding: 8px 11px; background: var(--ink); color: var(--on-ink); font: 600 12px/1.2 Inter, "Segoe UI", system-ui, sans-serif;
               box-shadow: var(--shadow); animation: drop .2s var(--ease); max-width: 340px; pointer-events: none; }
      .toast i { width: 14px; height: 14px; flex: none; color: var(--venom); }
      @media (prefers-color-scheme: light) { .toast i { color: #4dff88; } }
      .fl { position: fixed; pointer-events: none; border: 2px solid #4dff88; box-shadow: 0 0 0 3px rgba(77,255,136,.25), inset 0 0 14px rgba(77,255,136,.18); animation: fl .9s ease-out forwards; }
      @keyframes fl { 0% { opacity: 1; } 70% { opacity: .85; } 100% { opacity: 0; } }
      @media (prefers-reduced-motion: reduce) { * { animation: none !important; transition: none !important; } }
    </style>
    <div class="w">
      <button class="fbtn" id="fbtn" type="button" tabindex="-1" aria-label="Magellan">${CREST}<span class="cnt" id="cnt"></span></button>
      <div class="menu" id="menu" role="dialog" aria-label="Magellan suggestions"></div>
      <div class="bar" id="bar" role="dialog" aria-label="Save login to Magellan"></div>
      <div class="toast" id="toast" role="status"></div>
      <div id="fx"></div>
    </div>`;
  const $ = (id) => root.getElementById(id);
  const fbtn = $("fbtn"), cnt = $("cnt"), menu = $("menu"), bar = $("bar"), toastEl = $("toast"), fx = $("fx");

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }
  function icon(name, cls) {
    const i = el("i", cls);
    i.innerHTML = ICON[name]; // static markup only
    return i;
  }

  // ---------------------------------------------------------------- anti-clickjacking
  const SETTLE_MS = 400;
  const seen = new WeakMap(); // element -> browser-verified visibility
  const io = typeof IntersectionObserver === "function" && typeof IntersectionObserverEntry === "function" && "isVisible" in IntersectionObserverEntry.prototype
    ? new IntersectionObserver((entries) => { for (const e of entries) seen.set(e.target, e.isVisible); }, { trackVisibility: true, delay: 100 })
    : null;
  if (io) { io.observe(fbtn); io.observe(menu); io.observe(bar); }
  const settledAt = new WeakMap();
  const touch = (n) => settledAt.set(n, performance.now());

  function moveTo(n, top, left) {
    const t = Math.round(top) + "px", l = Math.round(left) + "px";
    if (n.style.top !== t || n.style.left !== l) { n.style.top = t; n.style.left = l; touch(n); }
  }
  function showAs(n, display) {
    if (n.style.display !== display) { n.style.display = display; touch(n); }
  }
  function genuine(ev, n) {
    if (!ev.isTrusted || !host.isConnected || host.getAttribute("style") !== HOST_STYLE) return false;
    if (performance.now() - (settledAt.get(n) || 0) < SETTLE_MS) return false;
    for (let p = host; p; p = parentOf(p)) {
      const cs = getComputedStyle(p);
      if (cs.opacity !== "1" || cs.visibility === "hidden" || cs.display === "none" || (cs.filter && cs.filter !== "none") || (cs.mixBlendMode && cs.mixBlendMode !== "normal")) return false;
    }
    return io ? seen.get(n) === true : true;
  }
  const BLOCKED = "The page hid or covered Magellan's menu, so the click was ignored. Use the Magellan toolbar button instead.";

  function mount() {
    if (host.getAttribute("style") !== HOST_STYLE) host.setAttribute("style", HOST_STYLE);
    if (!host.isConnected || host.parentNode !== document.documentElement || host.nextSibling) {
      try { document.documentElement.appendChild(host); } catch (_) {}
    }
  }

  // ---------------------------------------------------------------- fill flash and toast
  const flashes = new Set();
  function flash(target) {
    flashes.add(target);
    const r = target.getBoundingClientRect();
    if (r.width < 4) return;
    mount();
    const f = el("div", "fl");
    f.style.cssText = `top:${r.top - 2}px;left:${r.left - 2}px;width:${r.width + 4}px;height:${r.height + 4}px`;
    fx.appendChild(f);
    setTimeout(() => f.remove(), 950);
  }
  let toastTimer = null;
  function toast(text, near) {
    mount();
    toastEl.textContent = "";
    toastEl.append(icon("check"), el("span", "", text));
    const r = near && near.isConnected ? near.getBoundingClientRect() : null;
    showAs(toastEl, "flex");
    const w = Math.min(340, toastEl.offsetWidth || 220);
    if (r && r.bottom + 44 < window.innerHeight) moveTo(toastEl, r.bottom + 8, Math.max(8, Math.min(window.innerWidth - w - 8, r.left)));
    else moveTo(toastEl, 14, window.innerWidth - w - 14);
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => showAs(toastEl, "none"), 2600);
  }

  // ---------------------------------------------------------------- field button + menu
  let target = null; // the field the button sits in
  let ctx = null; // contextOf(target)
  let menuOpen = false;
  let peeked = null; // { url, at, state, items } for this frame
  let active = -1; // keyboard-highlighted row
  let rows = []; // [{ node, run, disabled }]
  let pollTimer = null;
  let pendingConfirm = null;

  async function peekState(force) {
    if (!force && peeked && peeked.url === location.href && performance.now() - peeked.at < 15000) return peeked;
    const r = await send({ type: "peek" });
    peeked = { url: location.href, at: performance.now(), state: r.t === "matches" ? "ok" : r.code === "locked" ? "locked" : "offline", items: r.t === "matches" ? r.items : [] };
    return peeked;
  }
  function paintCount() {
    cnt.className = "cnt";
    cnt.textContent = "";
    if (!peeked || !ctx) return;
    if (peeked.state === "locked") cnt.className = "cnt lock on";
    else if (peeked.state === "ok" && ctx.mode !== "card" && ctx.mode !== "identity") {
      const n = ctx.mode === "otp" ? peeked.items.filter((i) => i.has_totp).length : peeked.items.length;
      if (n) { cnt.textContent = n > 9 ? "9+" : String(n); cnt.className = "cnt on"; }
    }
  }

  function place() {
    if (!target || !target.isConnected || !visible(target)) return hide();
    const r = target.getBoundingClientRect();
    if (r.width >= 56) {
      let right = r.right - 6;
      // Step left of the site's own controls inside the field (show-password eyes, clear buttons).
      try {
        const y = r.top + r.height / 2;
        for (const x of [r.right - 12, r.right - 34]) {
          const hit = document.elementFromPoint(x, y);
          if (hit && hit !== target && hit !== host && !hit.contains(target) && !target.contains(hit)) {
            const hr = hit.getBoundingClientRect();
            if (hr.left > r.left + r.width / 2 && hr.width < 60) right = Math.min(right, hr.left - 4);
          }
        }
      } catch (_) {}
      showAs(fbtn, "block");
      moveTo(fbtn, r.top + (r.height - 22) / 2, Math.max(r.left + 2, right - 22));
    } else showAs(fbtn, "none");
    if (menuOpen) placeMenu(r);
  }
  function placeMenu(r) {
    const h = menu.offsetHeight || 200;
    const w = 320;
    const left = Math.max(6, Math.min(window.innerWidth - w - 6, r.left));
    const below = window.innerHeight - r.bottom;
    const up = below < h + 12 && r.top > below;
    menu.classList.toggle("up", up);
    moveTo(menu, up ? Math.max(6, r.top - h - 6) : r.bottom + 6, left);
  }
  function hide() {
    showAs(fbtn, "none");
    closeMenu();
  }
  function closeMenu() {
    menuOpen = false;
    fbtn.classList.remove("open");
    showAs(menu, "none");
    clearInterval(pollTimer);
    pollTimer = null;
    pendingConfirm = null;
  }

  function header() {
    const h = el("div", "head");
    const c = el("i", "crest");
    c.innerHTML = CREST;
    const led = el("i", "led" + (peeked && peeked.state === "locked" ? " warn" : peeked && peeked.state === "offline" ? " off" : ""));
    h.append(c, el("span", "brand", "Magellan"), el("span", "site", cfg && cfg.host ? cfg.host : location.hostname), led);
    return h;
  }
  function setRows(list) {
    rows = list;
    active = -1;
  }
  function highlight(i) {
    rows.forEach((r, k) => r.node.classList.toggle("active", k === i));
    active = i;
    if (rows[i]) rows[i].node.scrollIntoView({ block: "nearest" });
  }
  function row({ av, title, sub, mono, tag, tagClass, disabled, run, extra }) {
    const d = el("button", "item" + (disabled ? " dis" : ""));
    d.type = "button";
    d.tabIndex = -1;
    d.append(av);
    const tx = el("div", "tx");
    const b = el("b", "", title);
    tx.append(b);
    if (mono) tx.append(mono);
    else if (sub) tx.append(el("span", "", sub));
    d.append(tx);
    if (tag) d.append(el("span", "tag " + (tagClass || ""), tag));
    if (extra) d.append(extra);
    d.append(el("span", "kbd", "ENTER"));
    const entry = { node: d, run, disabled };
    d.addEventListener("mousedown", (e) => e.preventDefault()); // keep focus in the page field
    d.addEventListener("click", (ev) => {
      if (!ev.isTrusted || disabled) return;
      if (!genuine(ev, menu)) return renderNote("warn", "warn", "Blocked", BLOCKED);
      run();
    });
    d.addEventListener("mousemove", () => { const k = rows.indexOf(entry); if (k !== active) highlight(k); });
    return { node: d, entry };
  }
  function letterAv(name) {
    const a = el("div", "av", ([...String(name || "?")][0] || "?").toUpperCase());
    return a;
  }
  function iconAv(name, cls) {
    const a = el("div", "av" + (cls ? " " + cls : ""));
    a.append(icon(name));
    return a;
  }
  function colorPw(pw) {
    const s = el("span", "pw");
    for (const ch of pw) {
      const c = el("span", /[0-9]/.test(ch) ? "d" : /[^A-Za-z0-9]/.test(ch) ? "s" : "", ch);
      s.append(c);
    }
    return s;
  }

  function frame(children, footer) {
    menu.textContent = "";
    menu.append(header());
    if (cfg && cfg.embedded && ctx && ctx.mode !== "card") {
      const w = el("div", "warnline");
      w.append(icon("warn"), el("span", "", cfg.crossSite ? `This form is embedded in ${cfg.embedded}. Make sure you trust that site.` : `Embedded form on ${cfg.embedded}.`));
      menu.append(w);
    }
    const list = el("div", "list");
    list.append(...children);
    menu.append(list);
    if (footer !== false) menu.append(footer || foot());
    if (menuOpen) {
      showAs(menu, "flex");
      touch(menu); // the entries just appeared: ignore a click that was already on its way
      if (target) placeMenu(target.getBoundingClientRect());
    }
  }
  function foot(hintText) {
    const f = el("div", "foot");
    f.append(el("span", "hint", hintText || "↑↓ select · esc close"));
    const b = el("button", "lbtn");
    b.type = "button";
    b.tabIndex = -1;
    b.append(icon("app"), el("span", "", "Open app"));
    b.addEventListener("mousedown", (e) => e.preventDefault());
    b.addEventListener("click", (ev) => {
      if (!genuine(ev, menu)) return;
      send({ type: "show-app" });
      closeMenu();
    });
    f.append(b);
    return f;
  }
  function renderNote(cls, ic, title, text, button) {
    const n = el("div", "note " + (cls || ""));
    n.append(icon(ic));
    const t = el("div");
    t.append(el("b", "", title), document.createTextNode(text));
    n.append(t);
    setRows([]);
    if (button) {
      const f = el("div", "foot");
      const b = el("button", "lbtn primary");
      b.type = "button";
      b.tabIndex = -1;
      b.append(icon(button.icon || "app"), el("span", "", button.label));
      b.addEventListener("mousedown", (e) => e.preventDefault());
      b.addEventListener("click", (ev) => { if (genuine(ev, menu)) button.run(); });
      f.append(el("span", "hint", button.hint || ""), b);
      frame([n], f);
    } else frame([n]);
  }
  function renderLoading(text) {
    const n = el("div", "note");
    n.append(el("span", "spin"), el("span", "", text));
    setRows([]);
    frame([n], false);
  }

  // When the vault is locked or the app is closed, keep checking while the menu is open and
  // refresh as soon as it is ready.
  function waitForVault() {
    clearInterval(pollTimer);
    const until = Date.now() + 90000;
    pollTimer = setInterval(async () => {
      if (!menuOpen || Date.now() > until) return clearInterval(pollTimer);
      const p = await peekState(true);
      if (p.state === "ok") { clearInterval(pollTimer); pollTimer = null; paintCount(); renderMenu(); }
    }, 1500);
  }

  async function openMenu() {
    if (!target || !ctx) return;
    mount();
    clearTimeout(toastTimer);
    showAs(toastEl, "none"); // a leftover "Filled" toast must not sit over the new menu
    menuOpen = true;
    fbtn.classList.add("open");
    renderLoading("Looking up " + (ctx.mode === "card" ? "cards" : ctx.mode === "identity" ? "identities" : "logins") + "...");
    await renderMenu();
  }

  async function renderMenu() {
    const anchor = target;
    const c = ctx;
    if (!anchor || !c || !menuOpen) return;
    if (c.mode === "card" || c.mode === "identity") return renderVaultItems(anchor, c);
    const q = await send({ type: "query" });
    if (target !== anchor || !menuOpen) return;
    if (q.t === "error") {
      peeked = { url: location.href, at: performance.now(), state: q.code === "locked" ? "locked" : "offline", items: [] };
      paintCount();
      if (q.code === "locked") {
        renderNote("warn", "lock", "Magellan is locked", " Unlock it to see your logins. This menu refreshes by itself.", { label: "Unlock", icon: "lock", run: () => send({ type: "show-app" }) });
        return waitForVault();
      }
      if (q.code === "no_app") {
        renderNote("warn", "warn", "Magellan isn't running", " Start the app to use your vault.", { label: "Start", run: () => { send({ type: "show-app" }); waitForVault(); } });
        return waitForVault();
      }
      return renderNote("warn", "warn", "Something went wrong", " " + (q.message || ""));
    }
    peeked = { url: location.href, at: performance.now(), state: "ok", items: q.items };
    paintCount();
    const otp = c.mode === "otp";
    const items = q.items.filter((i) => !otp || i.has_totp);
    const out = [];
    const list = [];
    if (c.generate) {
      const g = await send({ type: "generate" });
      if (target !== anchor || !menuOpen) return;
      if (g.t === "generated") {
        let pw = g.password;
        const regen = el("button", "ibtn");
        regen.type = "button";
        regen.tabIndex = -1;
        regen.title = "Generate another";
        regen.innerHTML = ICON.refresh;
        const r = row({
          av: iconAv("key", "gen"),
          title: "Use a strong password",
          mono: colorPw(pw),
          extra: regen,
          run: () => {
            fillGenerated(pw, anchor);
            closeMenu();
            toast("Strong password filled. Magellan will offer to save it when you submit.", anchor);
          },
        });
        regen.addEventListener("mousedown", (e) => e.preventDefault());
        regen.addEventListener("click", async (ev) => {
          ev.stopPropagation();
          if (!genuine(ev, menu)) return;
          const n = await send({ type: "generate" });
          if (n.t === "generated") {
            pw = n.password;
            r.node.querySelector(".pw").replaceWith(colorPw(pw));
          }
        });
        out.push(r.node);
        list.push(r.entry);
      }
    }
    for (const it of items) {
      const r = row({
        av: letterAv(it.name),
        title: it.name,
        sub: it.reprompt ? "Needs your master password: use the app" : otp ? "Fill verification code" : it.username || "(no username)",
        tag: it.reprompt ? "LOCKED" : it.recent ? "LAST USED" : undefined,
        tagClass: it.recent && !it.reprompt ? "v" : "",
        disabled: it.reprompt,
        run: () => fillItem(it, anchor, otp),
      });
      out.push(r.node);
      list.push(r.entry);
    }
    if (!out.length) {
      return renderNote("", otp ? "clock" : "key", otp ? "No authenticator key saved" : "No saved login", otp ? ` for ${cfg.host}. Add one in Magellan.` : ` for ${cfg.host}. Magellan offers to save it after you sign in.`);
    }
    setRows(list);
    frame(out);
  }

  async function fillItem(it, anchor, otp) {
    if (cfg && cfg.crossSite && pendingConfirm !== it.id) {
      // Second, deliberate click required to fill a login into a frame another site embeds.
      pendingConfirm = it.id;
      return renderNote("warn", "warn", "Fill into an embedded form?", ` This sign-in form for ${cfg.host} is inside ${cfg.embedded}. Only continue if you expected that.`, {
        label: "Fill anyway",
        icon: "check",
        run: () => fillItem(it, anchor, otp),
      });
    }
    pendingConfirm = null;
    renderLoading("Filling...");
    const r = await send({ type: "fill", id: it.id, onlyTotp: otp });
    if (r.t === "fill") {
      closeMenu();
      const ok = fillLogin(r, anchor, otp);
      if (ok) toast(otp ? "Verification code filled" : r.totpCopied ? "Filled. Verification code copied for the next step" : "Filled " + it.name, anchor);
      else toast("Couldn't find the form fields to fill", anchor);
    } else if (r.code === "reprompt") renderNote("warn", "lock", "Master password required", " Open Magellan to use this login.", { label: "Open app", run: () => send({ type: "show-app" }) });
    else renderNote("warn", "warn", "Could not fill", " " + (r.message || ""));
  }

  async function renderVaultItems(anchor, c) {
    const r = await send({ type: "list-fillable", kind: c.mode });
    if (target !== anchor || !menuOpen) return;
    if (r.t === "error") {
      if (r.code === "locked") {
        renderNote("warn", "lock", "Magellan is locked", " Unlock it to fill this form.", { label: "Unlock", icon: "lock", run: () => send({ type: "show-app" }) });
        return waitForVault();
      }
      return renderNote("warn", "warn", r.code === "no_app" ? "Magellan isn't running" : "Something went wrong", " " + (r.message || ""), r.code === "no_app" ? { label: "Start", run: () => { send({ type: "show-app" }); waitForVault(); } } : undefined);
    }
    const out = [];
    const list = [];
    for (const it of r.items) {
      const x = row({
        av: iconAv(c.mode === "card" ? "card" : "person"),
        title: it.name,
        sub: it.reprompt ? "Needs your master password: use the app" : it.sub,
        tag: it.reprompt ? "LOCKED" : undefined,
        disabled: it.reprompt,
        run: async () => {
          renderLoading("Filling...");
          const d = await send({ type: c.mode === "card" ? "fill-card" : "fill-identity", id: it.id });
          if (d.t !== "card" && d.t !== "identity") return renderNote("warn", "warn", "Could not fill", " " + (d.message || ""));
          closeMenu();
          const ok = c.mode === "card" ? fillCard(d, anchor) : fillIdentity(d, anchor);
          toast(ok ? `Filled ${it.name}${cfg.embedded ? " (" + cfg.host + ")" : ""}` : "Couldn't find the fields to fill", anchor);
        },
      });
      out.push(x.node);
      list.push(x.entry);
    }
    if (!out.length) return renderNote("", c.mode === "card" ? "card" : "person", c.mode === "card" ? "No cards saved" : "No identities saved", " Add one in Magellan to fill forms like this.");
    setRows(list);
    frame(out);
  }

  // ---------------------------------------------------------------- events
  let lastPointer = { el: null, at: -Infinity };
  let lastTab = -Infinity; // not 0: performance.now() starts near 0, so a page's own autofocus would look user-initiated

  let cfgAt = 0;
  async function refreshConfig() {
    if (performance.now() - cfgAt < 10000) return;
    cfgAt = performance.now();
    const c = await send({ type: "config" });
    if (c && !c.t) cfg = c;
  }
  async function attach(field, userInitiated) {
    refreshConfig();
    if (!cfg || !cfg.inlineMenu || filling) return;
    if (!(field instanceof HTMLInputElement)) { target = null; ctx = null; hide(); return; } // selects and text areas are fill targets only
    const c = contextOf(field);
    if (!c || !usable(field)) { if (!host.contains(field)) { target = null; ctx = null; hide(); } return; }
    if (c.mode === "otp" && field.maxLength === 1 && otpBoxes(field)[0] !== field) return; // button on the first box only
    if (target !== field) closeMenu();
    target = field;
    ctx = c;
    send({ type: "focus" });
    mount();
    place();
    const p = await peekState(false);
    if (target !== field) return;
    paintCount();
    const hasSuggestions = p.state === "ok" && (c.mode === "otp" ? p.items.some((i) => i.has_totp) : p.items.length > 0);
    if (cfg.autoOpen && userInitiated && !menuOpen && (c.mode === "login" || c.mode === "otp") && (hasSuggestions || c.generate)) openMenu();
  }

  document.addEventListener("pointerdown", (e) => {
    if (!alive || !e.isTrusted) return;
    const t = e.composedPath()[0];
    if (e.composedPath().includes(host)) return;
    lastPointer = { el: t, at: performance.now() };
    if (t === target) {
      // Clicking into the field that already has focus toggles the suggestions.
      if (menuOpen) closeMenu();
      else if (cfg && cfg.autoOpen && deepActive() === t) setTimeout(() => attach(t, true), 0);
      return;
    }
    if (menuOpen) closeMenu();
  }, true);

  // Leaving the field hides the button (our own controls never take focus, see mousedown below).
  let blurTimer = null;
  document.addEventListener("focusout", (e) => {
    if (!alive || filling || e.composedPath()[0] !== target) return;
    clearTimeout(blurTimer);
    blurTimer = setTimeout(() => {
      if (!filling && target && deepActive() !== target) { target = null; ctx = null; hide(); }
    }, 200);
  }, true);

  document.addEventListener("focusin", (e) => {
    if (!alive || filling) return;
    const t = e.composedPath()[0];
    if (e.composedPath().includes(host)) return;
    if (!(t instanceof HTMLInputElement || t instanceof HTMLSelectElement || t instanceof HTMLTextAreaElement)) { target = null; ctx = null; hide(); return; }
    clearTimeout(blurTimer);
    const now = performance.now();
    const user = (lastPointer.el === t && now - lastPointer.at < 800) || now - lastTab < 800;
    attach(t, user);
  }, true);

  document.addEventListener("keydown", (e) => {
    if (!alive || !e.isTrusted) return;
    if (e.key === "Tab") lastTab = performance.now();
    const t = e.composedPath()[0];
    if (!target || t !== target) return;
    if (!menuOpen) {
      if (e.key === "ArrowDown" && !e.altKey && ctx && !(target instanceof HTMLSelectElement)) { e.preventDefault(); e.stopPropagation(); openMenu(); }
      return;
    }
    const n = rows.length;
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeMenu(); }
    else if (e.key === "ArrowDown" && n) { e.preventDefault(); e.stopPropagation(); highlight((active + 1 + n) % n); }
    else if (e.key === "ArrowUp" && n) { e.preventDefault(); e.stopPropagation(); highlight((active - 1 + n) % n); }
    else if (e.key === "Enter" && active >= 0 && rows[active]) {
      e.preventDefault();
      e.stopPropagation();
      // Same guarantees as a click: the menu must be genuinely visible and settled.
      if (!rows[active].disabled && genuine(e, menu)) rows[active].run();
    } else if (e.key === "Tab") closeMenu();
  }, true);

  let rafPending = false;
  const reposition = () => {
    if (rafPending || !target) return;
    rafPending = true;
    requestAnimationFrame(() => { rafPending = false; place(); });
  };
  window.addEventListener("scroll", reposition, true);
  window.addEventListener("resize", reposition, true);
  // Layout shifts without scrolling (animations, late-loading banners).
  setInterval(() => { if (alive && target && document.visibilityState === "visible") place(); }, 400);

  fbtn.addEventListener("mousedown", (e) => e.preventDefault()); // keep focus in the page field
  fbtn.addEventListener("click", (ev) => {
    if (!ev.isTrusted || !target) return;
    if (!genuine(ev, fbtn)) {
      menuOpen = true;
      return renderNote("warn", "warn", "Blocked", BLOCKED);
    }
    if (menuOpen) closeMenu();
    else openMenu();
  });

  // ============================================================================ save / update capture
  let lastSent = "";
  let watch = null;

  function captureFrom(start) {
    if (!cfg || !cfg.offerSave) return;
    const scope = start ? scopeOf(start) : bestLoginScope(null);
    if (!scope) return;
    const f = analyzeLogin(scope);
    const newPw = f.fresh.find((p) => p.value);
    const pw = newPw || f.current.find((p) => p.value);
    if (!pw || pw.value.length > 4096) return;
    // A login we just filled and nobody changed is already saved: the app answers "exists".
    const username = f.username && f.username.value ? f.username.value.trim() : "";
    const key = location.origin + "\u0000" + username + "\u0000" + pw.value;
    if (key === lastSent) return;
    lastSent = key;
    send({ type: "save-candidate", username, password: pw.value }).then((r) => {
      if (r && r.pending) watchFor(pw);
    });
  }
  // Multi-step sign-ins: what was typed into the username step is kept by the background worker
  // (never in the page's own storage) and used if the password step has no username field.
  let rememberedAt = "";
  function rememberUser(v) {
    v = String(v || "").trim().slice(0, 1024);
    if (!v || v === rememberedAt) return;
    rememberedAt = v;
    send({ type: "remember-user", value: v });
  }
  // After a submit: if the form goes away (single-page app) or the URL changes, the sign-in worked:
  // ask the background to show the "Save login?" bar. A form that stays (wrong password) does not.
  function watchFor(pw) {
    clearInterval(watch);
    const startUrl = location.href;
    const value = pw.value;
    let ticks = 0;
    watch = setInterval(() => {
      ticks++;
      const gone = !pw.isConnected || !visible(pw) || pw.value !== value;
      if (gone || location.href !== startUrl) {
        clearInterval(watch);
        send({ type: "save-ready" });
      } else if (ticks > 20) clearInterval(watch);
    }, 500);
  }

  document.addEventListener("submit", (e) => {
    if (!alive || !e.isTrusted) return;
    const f = e.target;
    if (f instanceof HTMLFormElement) {
      const pw = deepInputs(f).find((i) => i.type === "password" && i.value);
      if (pw) captureFrom(pw);
      else {
        const u = deepInputs(f).find((i) => usable(i) && ["username", "email"].includes(classify(i)) && i.value);
        if (u) rememberUser(u.value);
      }
    }
  }, true);
  document.addEventListener("keydown", (e) => {
    if (!alive || !e.isTrusted || e.key !== "Enter") return;
    const t = e.composedPath()[0];
    if (!(t instanceof HTMLInputElement)) return;
    if (t.type === "password") captureFrom(t);
    else if (["username", "email"].includes(classify(t)) && t.value) {
      rememberUser(t.value);
      const f = analyzeLogin(scopeOf(t));
      if (f.all.some((p) => p.value)) captureFrom(t);
    }
  }, true);
  document.addEventListener("click", (e) => {
    if (!alive || !e.isTrusted) return;
    const path = e.composedPath();
    if (path.includes(host)) return;
    const b = path.find((n) => n instanceof Element && n.matches && n.matches("button, input[type=submit], input[type=button], [role=button], a"));
    if (!b) return;
    const label = lower((b.textContent || "") + " " + (b.value || "") + " " + (b.getAttribute("aria-label") || "") + " " + (b.id || "") + " " + (b.getAttribute("name") || ""));
    const isSubmit = b.type === "submit" || RE.submit.test(label);
    if (!isSubmit || /(show|hide|reveal|toggle|eye|forgot|cancel|back)/.test(label)) return;
    const scope = b.form || scopeOf(b);
    const f = analyzeLogin(scope);
    if (f.all.some((p) => p.value)) captureFrom(f.all.find((p) => p.value));
    else if (f.username && f.username.value) rememberUser(f.username.value);
  }, true);

  // ============================================================================ save bar (top frame)
  let barKey = null;
  let barTimer = null;

  function showBar(s, note) {
    if (!IS_TOP || !s) return;
    mount();
    barKey = s.key;
    bar.classList.remove("done");
    bar.textContent = "";
    const top = el("div", "top");
    const c = el("i", "crest");
    c.innerHTML = CREST;
    const t = el("div", "t");
    const update = s.action === "update";
    t.append(
      el("b", "", update ? "Update password?" : "Save this login?"),
      el("span", "", update ? `${s.name}${s.username ? " · " + s.username : ""}` : s.username || "(no username)"),
      el("span", "m", s.host + " · to your Magellan vault"),
    );
    const x = el("button", "x");
    x.type = "button";
    x.title = "Not now";
    x.innerHTML = ICON.close;
    x.addEventListener("click", (ev) => { if (ev.isTrusted) answer("dismiss", ev, x); });
    top.append(c, t, x);
    bar.append(top);
    if (note) bar.append(el("div", "msg", note));
    const acts = el("div", "acts");
    const never = el("button", "lbtn ghost", "Never for this site");
    never.type = "button";
    never.addEventListener("click", (ev) => answer("never", ev, never));
    const go = el("button", "lbtn primary", s.action === "locked" ? "Unlock & save" : update ? "Update" : "Save");
    go.type = "button";
    go.addEventListener("click", (ev) => answer("save", ev, go));
    acts.append(update ? el("span") : never, go);
    bar.append(acts);
    const ttl = el("div", "ttl");
    ttl.style.animationDuration = "60s";
    bar.append(ttl);
    showAs(bar, "block");
    clearTimeout(barTimer);
    barTimer = setTimeout(() => showAs(bar, "none"), 60000);
  }
  async function answer(choice, ev, btn) {
    if (!genuine(ev, bar)) {
      const m = bar.querySelector(".msg") || el("div", "msg");
      m.textContent = BLOCKED;
      bar.insertBefore(m, bar.querySelector(".acts"));
      return;
    }
    if (choice === "dismiss") {
      showAs(bar, "none");
      send({ type: "save-answer", key: barKey, choice });
      return;
    }
    btn.disabled = true;
    const r = await send({ type: "save-answer", key: barKey, choice });
    if (r.state === "locked") return showBar(r.save, "Unlock Magellan, then press Save again.");
    if (r.state === "error") return showBar({ key: barKey, action: "new", name: "", host: location.hostname, username: "" }, r.message || "Could not save.");
    if (choice === "never") {
      showAs(bar, "none");
      return;
    }
    bar.classList.add("done");
    bar.textContent = "";
    const top = el("div", "top");
    const c = el("i", "crest");
    c.innerHTML = CREST;
    const t = el("div", "t");
    t.append(el("b", "", r.action === "update" ? "Password updated" : r.action === "exists" ? "Already saved" : "Saved to Magellan"), el("span", "", "Encrypted in your local vault."));
    top.append(c, t);
    bar.append(top);
    clearTimeout(barTimer);
    barTimer = setTimeout(() => showAs(bar, "none"), 2400);
  }

  // ============================================================================ messages from the extension
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!alive || sender.id !== chrome.runtime.id || !msg || typeof msg.type !== "string") return;
    if (msg.type === "toast") {
      toast(String(msg.text || "").slice(0, 200), deepActive());
      return;
    }
    if (msg.type === "save-prompt") {
      if (IS_TOP && msg.save && msg.save.key !== barKey) showBar(msg.save);
      return;
    }
    // Data matched for an origin is never used anywhere else.
    if (typeof msg.origin !== "string" || msg.origin !== location.origin) return sendResponse({ ok: false, reason: "origin" });
    let ok = false;
    const anchor = target && target.isConnected ? target : deepActive();
    if (msg.type === "fill-creds") ok = fillLogin({ username: msg.username || "", password: msg.password || "", totp: msg.totp || null }, anchor, !!msg.onlyTotp);
    else if (msg.type === "fill-generated") ok = fillGenerated(String(msg.password || ""), anchor);
    else if (msg.type === "fill-card" && msg.data) ok = fillCard(msg.data, anchor);
    else if (msg.type === "fill-identity" && msg.data) ok = fillIdentity(msg.data, anchor);
    else return sendResponse({ ok: false, reason: "unknown" });
    closeMenu();
    sendResponse(ok ? { ok: true } : { ok: false, reason: "no fields" });
  });

  function teardown() {
    alive = false;
    clearInterval(watch);
    clearInterval(pollTimer);
    try { host.remove(); } catch (_) {}
  }

  // ============================================================================ start
  (async () => {
    cfg = await send({ type: "config" });
    cfgAt = performance.now();
    if (!cfg || cfg.t === "error" || !cfg.fillable) { cfg = null; return; }
    if (IS_TOP) {
      const p = await send({ type: "save-pending" });
      if (p && p.save) showBar(p.save);
    }
    const a = deepActive();
    if (a && a !== document.body) attach(a, false);
  })();
})();
