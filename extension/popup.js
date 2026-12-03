const $ = (id) => document.getElementById(id);
const send = (m) => new Promise((r) => chrome.runtime.sendMessage(m, (x) => r(x || { t: "error", message: "No response" })));

// Same hash, tone and pattern as the desktop app, so a site looks the same in both places.
function avatarStyle(name) {
  let h = 5381;
  for (const b of new TextEncoder().encode(name)) h = (Math.imul(h, 33) ^ b) >>> 0;
  const tone = [4, 8, 12, 16][h % 4];
  return { bg: `color-mix(in srgb, var(--text) ${tone}%, var(--surface))`, pattern: Math.floor(h / 4) % 4 };
}

const ICONS = {
  lock: '<path d="M7 11V8a5 5 0 0 1 10 0v3"/><rect x="5" y="11" width="14" height="10" rx="2"/>',
  plug: '<path d="M9 2v6M15 2v6M6 8h12v4a6 6 0 0 1-12 0z M12 18v4"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
};
function svg(name) {
  return `<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${ICONS[name]}</svg>`;
}

function setState(text, cls) {
  const s = $("state");
  s.textContent = text;
  s.className = "chip " + (cls || "");
}

function empty(box, tone, icon, title, text) {
  const d = document.createElement("div");
  d.className = "empty " + tone;
  const sig = document.createElement("div");
  sig.className = "sig";
  sig.innerHTML = svg(icon);
  d.appendChild(sig);
  const t = document.createElement("div");
  const b = document.createElement("b");
  b.textContent = title;
  t.append(b, document.createTextNode(text));
  d.appendChild(t);
  box.appendChild(d);
}

function showUpdate(st) {
  const bar = $("update");
  const stale = st && st.t === "status" && st.ext_update === true;
  bar.hidden = !stale;
  if (stale) {
    $("update-text").textContent = `Running v${chrome.runtime.getManifest().version}; the app has a newer one. Reloading takes a second.`;
  }
}

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const st = await send({ type: "status" });
  showUpdate(st);
  const box = $("logins");
  box.textContent = "";
  if (st.t === "error") {
    setState("Offline", "bad");
    empty(box, "bad", "plug", "Magellan is not running", st.message || "Open the app and unlock it.");
  } else if (st.locked) {
    setState("Locked", "warn");
    empty(box, "warn", "lock", "Vault is locked", "Open Magellan and unlock it to fill logins.");
  } else {
    setState("Unlocked", "ok");
    const q = tab ? await send({ type: "query", tabId: tab.id }) : { t: "matches", items: [] };
    if (q.t !== "matches" || !q.items.length) {
      empty(box, "plain", "search", "No saved login for this site", "Logins you save in Magellan show up here.");
    } else {
      for (const it of q.items) box.appendChild(row(it, tab, box));
    }
  }
  regen();
}

function row(it, tab, box) {
  const r = document.createElement("button");
  r.type = "button";
  r.className = "item";
  const st = avatarStyle(it.name);
  const av = document.createElement("div");
  av.className = "av" + (st.pattern ? " p" + st.pattern : "");
  av.style.background = st.bg;
  av.textContent = ([...it.name][0] || "?").toUpperCase();
  const t = document.createElement("div");
  t.className = "t";
  const b = document.createElement("b");
  b.textContent = it.name;
  const s = document.createElement("span");
  s.textContent = it.username || "(no username)";
  t.append(b, s);
  const go = document.createElement("span");
  go.className = "go";
  go.textContent = "FILL >";
  r.append(av, t, go);
  r.addEventListener("click", async () => {
    const res = await send({ type: "fill", id: it.id, tabId: tab.id });
    if (res.t === "filled") return window.close();
    box.querySelectorAll(".msg").forEach((n) => n.remove());
    const m = document.createElement("div");
    m.className = "msg";
    m.textContent = res.code === "reprompt" ? "Open Magellan and enter your master password for this item." : res.message || "Could not fill.";
    box.appendChild(m);
  });
  return r;
}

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
  const c = document.createElement("i");
  c.style.transitionDelay = `${i * 12}ms`;
  meterEl.appendChild(c);
}
function bitsOf(pw, symbols) {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (symbols || /[^a-zA-Z0-9]/.test(pw)) pool += 32;
  return pool ? Math.round(pw.length * Math.log2(pool)) : 0;
}
function paintStrength(pw) {
  const bits = bitsOf(pw, $("sym").checked);
  const lvl = bits < 40 ? 0 : bits < 60 ? 1 : bits < 80 ? 2 : bits < 100 ? 3 : 4;
  const colour = LEVELS[lvl][1];
  meterEl.style.setProperty("--meter", colour);
  $("strength").style.setProperty("--meter", colour);
  const lit = pw ? Math.round(((lvl + 1) / 5) * CELLS) : 0;
  [...meterEl.children].forEach((el, i) => el.classList.toggle("on", i < lit));
  $("strength").textContent = pw ? LEVELS[lvl][0] : " ";
  $("bits").textContent = pw ? `${bits} bits` : "";
}

async function regen() {
  const g = await send({ type: "generate", length: Number($("len").value), symbols: $("sym").checked });
  const pw = g.t === "generated" ? g.password : "";
  $("out").value = pw;
  paintStrength(pw);
}

$("len").addEventListener("input", () => { $("lenv").textContent = $("len").value; regen(); });
$("sym").addEventListener("change", regen);
$("regen").addEventListener("click", regen);
$("out").addEventListener("focus", () => $("out").select());
$("copy").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("out").value);
  $("copy").textContent = "Copied";
  $("copy").classList.add("done");
  setTimeout(() => { $("copy").textContent = "Copy"; $("copy").classList.remove("done"); }, 1200);
  // Best effort: wipe the clipboard after 30 seconds if the popup is still open.
  setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30000);
});
// The app has already rewritten the extension folder; reloading picks the new files up.
$("reload").addEventListener("click", () => chrome.runtime.reload());
$("ver").textContent = `MGLN // EXT v${chrome.runtime.getManifest().version}`;
init();
