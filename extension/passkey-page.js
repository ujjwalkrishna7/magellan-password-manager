// Magellan passkeys - PAGE world. Wraps navigator.credentials.create/get for WebAuthn requests and
// hands them to the extension. This script is intentionally dumb: it only marshals bytes. The app
// decides everything (origin and RP-ID checks, user approval, signing). Anything it cannot or should
// not handle (conditional UI, security keys, extensions like PRF, errors, no matching passkey,
// vault locked, app not running) is passed straight to the browser's own implementation.
(() => {
  const creds = navigator.credentials;
  if (!creds || typeof window.PublicKeyCredential !== "function" || window.__magellanPasskeysInstalled) return;
  Object.defineProperty(window, "__magellanPasskeysInstalled", { value: true });

  const CHANNEL = "magellan-passkeys-v1";
  const origCreate = creds.create.bind(creds);
  const origGet = creds.get.bind(creds);
  const waiting = new Map();
  let seq = 0;

  window.addEventListener("message", (e) => {
    const d = e.data;
    if (e.source !== window || !d || d.channel !== CHANNEL || d.dir !== "from-ext") return;
    const w = waiting.get(d.id);
    if (w) {
      waiting.delete(d.id);
      w(d.reply);
    }
  });

  const b64u = (buf) => {
    const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const unb64u = (s) => {
    const t = String(s).replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(t + "=".repeat((4 - (t.length % 4)) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  };
  const isBuf = (x) => x instanceof ArrayBuffer || ArrayBuffer.isView(x);

  function abortError(signal) {
    return signal && signal.reason !== undefined ? signal.reason : new DOMException("The operation was aborted.", "AbortError");
  }

  // Send a request to the bridge and wait for its final answer. Rejects if the page aborts.
  function request(kind, payload, signal) {
    return new Promise((resolve, reject) => {
      const id = ++seq + ":" + Math.random().toString(36).slice(2);
      const done = (v) => {
        if (signal) signal.removeEventListener("abort", onAbort);
        resolve(v);
      };
      const onAbort = () => {
        waiting.delete(id);
        window.postMessage({ channel: CHANNEL, dir: "to-ext", id, kind: "cancel" }, window.location.origin);
        reject(abortError(signal));
      };
      if (signal) {
        if (signal.aborted) return reject(abortError(signal));
        signal.addEventListener("abort", onAbort, { once: true });
      }
      waiting.set(id, done);
      window.postMessage({ channel: CHANNEL, dir: "to-ext", id, kind, payload }, window.location.origin);
    });
  }

  const define = (o, props) => {
    for (const k of Object.keys(props)) Object.defineProperty(o, k, { value: props[k], enumerable: typeof props[k] !== "function", configurable: true });
    return o;
  };

  function buildCredential(kind, r) {
    const rawId = unb64u(r.credential_id);
    const clientDataJSON = unb64u(r.client_data_json);
    const authenticatorData = unb64u(r.authenticator_data);
    let response, json;
    if (kind === "create") {
      const attestationObject = unb64u(r.attestation_object);
      const publicKey = unb64u(r.public_key);
      const transports = ["internal", "hybrid"];
      response = define(Object.create(window.AuthenticatorAttestationResponse ? AuthenticatorAttestationResponse.prototype : Object.prototype), {
        clientDataJSON,
        attestationObject,
        getTransports: () => transports.slice(),
        getAuthenticatorData: () => authenticatorData,
        getPublicKey: () => publicKey,
        getPublicKeyAlgorithm: () => r.public_key_alg,
      });
      json = { clientDataJSON: r.client_data_json, attestationObject: r.attestation_object, transports, publicKeyAlgorithm: r.public_key_alg, publicKey: r.public_key, authenticatorData: r.authenticator_data };
    } else {
      const userHandle = r.user_handle ? unb64u(r.user_handle) : null;
      response = define(Object.create(window.AuthenticatorAssertionResponse ? AuthenticatorAssertionResponse.prototype : Object.prototype), {
        clientDataJSON,
        authenticatorData,
        signature: unb64u(r.signature),
        userHandle,
      });
      json = { clientDataJSON: r.client_data_json, authenticatorData: r.authenticator_data, signature: r.signature, userHandle: r.user_handle || null };
    }
    const ext = kind === "create" ? { credProps: { rk: true } } : {};
    return define(Object.create(PublicKeyCredential.prototype), {
      id: r.credential_id,
      rawId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => JSON.parse(JSON.stringify(ext)),
      toJSON: () => ({ id: r.credential_id, rawId: r.credential_id, type: "public-key", authenticatorAttachment: "platform", clientExtensionResults: ext, response: json }),
    });
  }

  function wantsNative(options, pk) {
    if (options.mediation === "conditional") return true; // passkey autofill UI belongs to the browser
    const sel = pk.authenticatorSelection || {};
    if (sel.authenticatorAttachment === "cross-platform") return true;
    const hints = Array.isArray(pk.hints) ? pk.hints : [];
    if (hints.includes("security-key") || hints.includes("hybrid")) return true;
    const ext = pk.extensions || {};
    if (ext.prf || ext.largeBlob) return true; // not supported here
    return false;
  }

  const ids = (list) => (Array.isArray(list) ? list.filter((c) => c && isBuf(c.id)).map((c) => b64u(c.id)) : []);

  async function handle(kind, options, native) {
    const pk = options && options.publicKey;
    if (!pk || !isBuf(pk.challenge) || wantsNative(options, pk)) return native(options);
    let payload;
    try {
      if (kind === "create") {
        if (!pk.user || !isBuf(pk.user.id)) return native(options);
        payload = {
          rpId: (pk.rp && typeof pk.rp.id === "string") ? pk.rp.id : null,
          rpName: (pk.rp && typeof pk.rp.name === "string") ? pk.rp.name : "",
          userId: b64u(pk.user.id),
          userName: typeof pk.user.name === "string" ? pk.user.name : "",
          userDisplayName: typeof pk.user.displayName === "string" ? pk.user.displayName : "",
          challenge: b64u(pk.challenge),
          algs: Array.isArray(pk.pubKeyCredParams) ? pk.pubKeyCredParams.filter((p) => p && p.type === "public-key" && Number.isInteger(p.alg)).map((p) => p.alg) : [],
          exclude: ids(pk.excludeCredentials),
        };
      } else {
        payload = {
          rpId: typeof pk.rpId === "string" ? pk.rpId : null,
          challenge: b64u(pk.challenge),
          allow: ids(pk.allowCredentials),
        };
      }
    } catch (_) {
      return native(options);
    }
    let reply;
    try {
      reply = await request(kind, payload, options.signal);
    } catch (e) {
      throw e; // page aborted
    }
    switch (reply && reply.status) {
      case "ok":
        try {
          return buildCredential(kind, reply.result);
        } catch (_) {
          return native(options);
        }
      case "denied":
        throw new DOMException("The operation either timed out or was not allowed.", "NotAllowedError");
      case "excluded":
        throw new DOMException("The authenticator was previously registered.", "InvalidStateError");
      default:
        return native(options); // fallback: let the browser handle it
    }
  }

  creds.create = function create(options) {
    return handle("create", options, origCreate);
  };
  creds.get = function get(options) {
    return handle("get", options, origGet);
  };
})();
