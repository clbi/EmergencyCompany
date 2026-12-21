"use strict";
// Passkeys (WebAuthn) for sign-in, registration and the account page.
(() => {
  const body = document.body;
  const base = body.dataset.base || "";
  const err = document.getElementById("passkey-err");
  const show = (msg) => { if (err) err.textContent = msg; };

  const b64u = {
    decode: (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0)),
    encode: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
  };

  async function post(path, data) {
    const r = await fetch(base + path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data), credentials: "same-origin" });
    const out = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(out.error || "Something went wrong.");
    return out;
  }

  function friendly(e) {
    if (e && e.name === "NotAllowedError") return "Cancelled, or no passkey chosen.";
    if (e && e.name === "InvalidStateError") return "This device already has a passkey for your account.";
    return (e && e.message) || "Something went wrong.";
  }

  const supported = !!window.PublicKeyCredential;

  // Inloggning
  const loginBtn = document.getElementById("passkey-login");
  if (loginBtn && supported) {
    document.getElementById("passkey").hidden = false;
    loginBtn.addEventListener("click", async () => {
      show("");
      loginBtn.disabled = true;
      try {
        const { ceremony, publicKey } = await post("/passkey/login/begin", { req: body.dataset.req });
        publicKey.challenge = b64u.decode(publicKey.challenge);
        for (const c of publicKey.allowCredentials || []) c.id = b64u.decode(c.id);
        const cred = await navigator.credentials.get({ publicKey });
        const res = await post("/passkey/login/finish?ceremony=" + encodeURIComponent(ceremony), {
          id: cred.id, rawId: b64u.encode(cred.rawId), type: cred.type,
          response: {
            clientDataJSON: b64u.encode(cred.response.clientDataJSON),
            authenticatorData: b64u.encode(cred.response.authenticatorData),
            signature: b64u.encode(cred.response.signature),
            userHandle: cred.response.userHandle ? b64u.encode(cred.response.userHandle) : null,
          },
        });
        location.assign(res.redirect);
      } catch (e) {
        show(friendly(e));
        loginBtn.disabled = false;
      }
    });
  }

  // Registrering
  const regBtn = document.getElementById("passkey-register");
  if (regBtn) {
    if (!supported) {
      regBtn.disabled = true;
      show("The browser does not support passkeys.");
    }
    regBtn.addEventListener("click", async () => {
      show("");
      regBtn.disabled = true;
      try {
        const { ceremony, publicKey } = await post("/passkey/register/begin", {});
        publicKey.challenge = b64u.decode(publicKey.challenge);
        publicKey.user.id = b64u.decode(publicKey.user.id);
        for (const c of publicKey.excludeCredentials || []) c.id = b64u.decode(c.id);
        const cred = await navigator.credentials.create({ publicKey });
        const name = (document.getElementById("passkey-name") || {}).value || "";
        await post("/passkey/register/finish?ceremony=" + encodeURIComponent(ceremony) + "&name=" + encodeURIComponent(name), {
          id: cred.id, rawId: b64u.encode(cred.rawId), type: cred.type,
          response: {
            clientDataJSON: b64u.encode(cred.response.clientDataJSON),
            attestationObject: b64u.encode(cred.response.attestationObject),
            transports: cred.response.getTransports ? cred.response.getTransports() : [],
          },
        });
        location.assign(body.dataset.continue);
      } catch (e) {
        show(friendly(e));
        regBtn.disabled = false;
      }
    });
  }

  // Removal on the account page
  for (const btn of document.querySelectorAll("[data-delete]")) {
    let armed = false;
    btn.addEventListener("click", async () => {
      if (!armed) { armed = true; btn.textContent = "Confirm"; return; }
      btn.disabled = true;
      try { await post("/passkey/delete", { id: btn.dataset.delete }); location.reload(); }
      catch (e) { show(friendly(e)); btn.disabled = false; }
    });
  }
})();
