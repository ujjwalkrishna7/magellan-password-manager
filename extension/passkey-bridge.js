// Magellan passkeys - extension (isolated) world bridge between passkey-page.js and the service
// worker. It holds no trust: the service worker attaches the browser-verified page URL, and the app
// validates and asks the user. It polls for the user's answer so no long-lived channel is needed.

(() => {
  const CHANNEL = "magellan-passkeys-v1";
  const active = new Map(); // request id -> { cancelled, ticket }
  const POLL_MS = 400;
  const GIVE_UP_MS = 125000; // a little longer than the app's own 120 s prompt lifetime

  const send = (m) =>
    new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(m, (r) => resolve(chrome.runtime.lastError || !r ? { t: "error", code: "no_app", message: "No response" } : r));
      } catch (_) {
        resolve({ t: "error", code: "no_app", message: "Extension unavailable" });
      }
    });
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  const str = (v, max) => (typeof v === "string" && v.length <= max ? v : null);
  const strList = (v, max, each) => (Array.isArray(v) && v.length <= max && v.every((x) => typeof x === "string" && x.length <= each) ? v : null);

  function sanitize(kind, p) {
    if (!p || typeof p !== "object") return null;
    const challenge = str(p.challenge, 4096);
    if (challenge === null) return null;
    const rpId = p.rpId === null || p.rpId === undefined ? null : str(p.rpId, 253);
    if (p.rpId !== null && p.rpId !== undefined && rpId === null) return null;
    if (kind === "get") {
      const allow = strList(p.allow, 64, 4096);
      return allow === null ? null : { rpId, challenge, allow };
    }
    const userId = str(p.userId, 4096);
    const exclude = strList(p.exclude, 64, 4096);
    const algs = Array.isArray(p.algs) && p.algs.length <= 32 && p.algs.every(Number.isInteger) ? p.algs : null;
    if (userId === null || exclude === null || algs === null) return null;
    return {
      rpId,
      rpName: str(p.rpName, 1024) || "",
      userId,
      userName: str(p.userName, 1024) || "",
      userDisplayName: str(p.userDisplayName, 1024) || "",
      challenge,
      algs,
      exclude,
    };
  }

  function toReply(r) {
    switch (r && r.t) {
      case "passkey_created":
      case "passkey_asserted":
        return { status: "ok", result: r };
      case "passkey_declined":
        return { status: r.fallback ? "fallback" : "denied" };
      case "error":
        return { status: r.code === "excluded" ? "excluded" : "fallback" };
      default:
        return { status: "fallback" };
    }
  }

  async function run(kind, payload, st) {
    let r = await send({ type: kind === "create" ? "passkey_create" : "passkey_get", ...payload });
    if (r.t === "passkey_pending" && typeof r.ticket === "string") {
      st.ticket = r.ticket;
      const deadline = Date.now() + GIVE_UP_MS;
      while (!st.cancelled && Date.now() < deadline) {
        await sleep(POLL_MS);
        r = await send({ type: "passkey_poll", ticket: st.ticket });
        if (r.t !== "passkey_waiting") break;
      }
      if (r.t === "passkey_waiting") {
        send({ type: "passkey_cancel", ticket: st.ticket });
        return { status: "denied" };
      }
    }
    return toReply(r);
  }

  window.addEventListener("message", async (e) => {
    const d = e.data;
    if (e.source !== window || !d || d.channel !== CHANNEL || d.dir !== "to-ext" || typeof d.id !== "string") return;
    if (d.kind === "cancel") {
      const st = active.get(d.id);
      if (st) {
        st.cancelled = true;
        if (st.ticket) send({ type: "passkey_cancel", ticket: st.ticket });
      }
      return;
    }
    const reply = (r) => window.postMessage({ channel: CHANNEL, dir: "from-ext", id: d.id, reply: r }, window.location.origin);
    if ((d.kind !== "create" && d.kind !== "get") || active.has(d.id) || active.size >= 4) return reply({ status: "fallback" });
    const payload = sanitize(d.kind, d.payload);
    if (!payload) return reply({ status: "fallback" });
    const st = { cancelled: false, ticket: null };
    active.set(d.id, st);
    let out;
    try {
      out = await run(d.kind, payload, st);
    } catch (_) {
      out = { status: "fallback" };
    }
    active.delete(d.id);
    if (!st.cancelled) reply(out);
  });
})();
