const $ = (id) => document.getElementById(id);
const send = (m) => new Promise((r) => chrome.runtime.sendMessage(m, (x) => r(x || { t: "error", message: "No response" })));
const COLORS = ["#6c8cff", "#a78bfa", "#f472b6", "#fb923c", "#34d399", "#38bdf8", "#facc15", "#f87171"];
const color = (s) => COLORS[([...s].reduce((a, c) => (a * 33) ^ c.charCodeAt(0), 5381) >>> 0) % 8];

function setState(text, cls) { const s = $("state"); s.textContent = text; s.className = "state " + (cls || ""); }

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const st = await send({ type: "status" });
  const box = $("logins");
  box.textContent = "";
  const muted = (t) => { const d = document.createElement("div"); d.className = "muted"; d.textContent = t; box.appendChild(d); };
  if (st.t === "error") {
    setState("offline", "bad");
    muted(st.message || "Magellan is not running.");
  } else if (st.locked) {
    setState("locked", "bad");
    muted("Magellan is locked. Open the app and unlock it.");
  } else {
    setState("unlocked", "ok");
    const q = await send({ type: "query", tabId: tab.id });
    if (q.t !== "matches" || !q.items.length) {
      muted("No saved login for this site.");
    } else {
      for (const it of q.items) {
        const row = document.createElement("div");
        row.className = "item";
        const av = document.createElement("div");
        av.className = "av";
        av.style.background = color(it.name);
        av.textContent = (it.name[0] || "?").toUpperCase();
        const t = document.createElement("div");
        t.className = "t";
        const b = document.createElement("b");
        b.textContent = it.name;
        const s = document.createElement("span");
        s.textContent = it.username || "(no username)";
        t.append(b, s);
        row.append(av, t);
        row.addEventListener("click", async () => {
          const r = await send({ type: "fill", id: it.id, tabId: tab.id });
          if (r.t === "filled") window.close();
          else muted(r.code === "reprompt" ? "Open Magellan and enter your master password for this item." : r.message || "Could not fill.");
        });
        box.appendChild(row);
      }
    }
  }
  regen();
}

async function regen() {
  const g = await send({ type: "generate", length: Number($("len").value), symbols: $("sym").checked });
  $("out").value = g.t === "generated" ? g.password : "";
}

$("len").addEventListener("input", () => { $("lenv").textContent = $("len").value; regen(); });
$("sym").addEventListener("change", regen);
$("regen").addEventListener("click", regen);
$("copy").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("out").value);
  $("copy").textContent = "Copied";
  setTimeout(() => ($("copy").textContent = "Copy"), 1200);
  // Best effort: wipe the clipboard after 30 seconds if the popup is still open.
  setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30000);
});
init();
