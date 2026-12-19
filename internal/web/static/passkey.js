// Passkey login and registration for socd. Loaded only on the login page
// and the passkey page; the server does all verification.
"use strict";

(function () {
  const b64u = {
    decode(s) {
      s = s.replace(/-/g, "+").replace(/_/g, "/");
      const bin = atob(s + "===".slice((s.length + 3) % 4));
      return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
    },
    encode(buf) {
      let bin = "";
      for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    },
  };

  function el(id) {
    return document.getElementById(id);
  }

  function showError(msg) {
    const e = el("passkey-error");
    if (e) {
      e.textContent = msg;
      e.hidden = !msg;
    }
    const ok = el("passkey-ok");
    if (ok && msg) ok.hidden = true;
  }

  async function post(path, body) {
    const res = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    let data = {};
    try {
      data = await res.json();
    } catch (_) {}
    if (!res.ok) throw new Error(data.error || "Något gick fel (" + res.status + ").");
    return data;
  }

  // The browser's own message when the user cancels or the key is unknown
  // is not useful; say what to do instead.
  function friendly(err) {
    if (err && err.name === "NotAllowedError") return "Avbrutet, eller så godtogs inte nyckeln. Försök igen.";
    if (err && err.name === "InvalidStateError") return "Den här nyckeln är redan registrerad.";
    if (err && err.name === "SecurityError") return "Webbläsaren nekade. Passkeys kräver socd:s värdnamn och ett giltigt certifikat.";
    return (err && err.message) || String(err);
  }

  function credentialJSON(cred) {
    const r = cred.response;
    const out = { id: cred.id, rawId: b64u.encode(cred.rawId), type: cred.type, response: {} };
    out.response.clientDataJSON = b64u.encode(r.clientDataJSON);
    if (r.attestationObject) {
      out.response.attestationObject = b64u.encode(r.attestationObject);
      if (r.getTransports) out.response.transports = r.getTransports();
    }
    if (r.authenticatorData) {
      out.response.authenticatorData = b64u.encode(r.authenticatorData);
      out.response.signature = b64u.encode(r.signature);
      if (r.userHandle) out.response.userHandle = b64u.encode(r.userHandle);
    }
    if (cred.authenticatorAttachment) out.authenticatorAttachment = cred.authenticatorAttachment;
    out.clientExtensionResults = cred.getClientExtensionResults ? cred.getClientExtensionResults() : {};
    return out;
  }

  async function login() {
    showError("");
    const opts = (await post("/passkeys/login/begin")).publicKey;
    opts.challenge = b64u.decode(opts.challenge);
    (opts.allowCredentials || []).forEach((c) => (c.id = b64u.decode(c.id)));
    const cred = await navigator.credentials.get({ publicKey: opts });
    const res = await post("/passkeys/login/finish", credentialJSON(cred));
    location.assign(res.redirect || "/");
  }

  async function register(name) {
    showError("");
    const opts = (await post("/passkeys/register/begin", { name: name })).publicKey;
    opts.challenge = b64u.decode(opts.challenge);
    opts.user.id = b64u.decode(opts.user.id);
    (opts.excludeCredentials || []).forEach((c) => (c.id = b64u.decode(c.id)));
    const cred = await navigator.credentials.create({ publicKey: opts });
    await post("/passkeys/register/finish", credentialJSON(cred));
    location.assign("/passkeys");
  }

  function init() {
    const supported = window.isSecureContext && !!window.PublicKeyCredential;
    const unsupported = el("passkey-unsupported");

    const loginBtn = el("passkey-login");
    if (loginBtn) {
      if (!supported) {
        if (unsupported) unsupported.hidden = false;
        return;
      }
      loginBtn.hidden = false;
      loginBtn.addEventListener("click", async () => {
        loginBtn.disabled = true;
        try {
          await login();
        } catch (err) {
          showError(friendly(err));
        } finally {
          loginBtn.disabled = false;
        }
      });
    }

    const form = el("passkey-register");
    if (form) {
      const btn = el("passkey-add");
      if (!supported) {
        if (unsupported) unsupported.hidden = false;
        btn.disabled = true;
        return;
      }
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        btn.disabled = true;
        try {
          await register(el("pk-name").value);
        } catch (err) {
          showError(friendly(err));
        } finally {
          btn.disabled = false;
        }
      });
    }
  }

  init();
})();
