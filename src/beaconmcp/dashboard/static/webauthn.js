window.BeaconPasskeys = (function() {
  "use strict";

  function supported() {
    // a secure loopback IP still isn't a valid rp domain
    const host = window.location.hostname;
    if (host.includes(":") || /^([0-9]+\.){3}[0-9]+$/.test(host)) return false;
    return !!(window.isSecureContext && window.PublicKeyCredential && navigator.credentials &&
              navigator.credentials.create && navigator.credentials.get);
  }

  function b64urlToBuf(value) {
    var s = String(value).replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = window.atob(s);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  function bufToB64url(buf) {
    var bytes = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return window.btoa(bin)
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function decodeDescriptors(list) {
    return (list || []).map(function(d) {
      var out = { type: d.type || "public-key", id: b64urlToBuf(d.id) };
      if (d.transports && d.transports.length) out.transports = d.transports;
      return out;
    });
  }

  function register(options) {
    var publicKey = Object.assign({}, options);
    publicKey.challenge = b64urlToBuf(options.challenge);
    publicKey.user = Object.assign({}, options.user, {
      id: b64urlToBuf(options.user.id),
    });
    publicKey.excludeCredentials = decodeDescriptors(options.excludeCredentials);
    return navigator.credentials.create({ publicKey: publicKey }).then(function(cred) {
      if (!cred) throw new Error("No credential was created.");
      var response = cred.response;
      var out = {
        id: cred.id,
        rawId: bufToB64url(cred.rawId),
        type: cred.type,
        clientExtensionResults: cred.getClientExtensionResults
          ? cred.getClientExtensionResults() : {},
        response: {
          clientDataJSON: bufToB64url(response.clientDataJSON),
          attestationObject: bufToB64url(response.attestationObject),
        },
      };
      if (cred.authenticatorAttachment) {
        out.authenticatorAttachment = cred.authenticatorAttachment;
      }
      if (response.getTransports) {
        try { out.response.transports = response.getTransports(); } catch (e) {}
      }
      return out;
    });
  }

  function authenticate(options) {
    var publicKey = Object.assign({}, options);
    publicKey.challenge = b64urlToBuf(options.challenge);
    publicKey.allowCredentials = decodeDescriptors(options.allowCredentials);
    return navigator.credentials.get({ publicKey: publicKey }).then(function(cred) {
      if (!cred) throw new Error("No passkey was selected.");
      var response = cred.response;
      return {
        id: cred.id,
        rawId: bufToB64url(cred.rawId),
        type: cred.type,
        clientExtensionResults: cred.getClientExtensionResults
          ? cred.getClientExtensionResults() : {},
        response: {
          clientDataJSON: bufToB64url(response.clientDataJSON),
          authenticatorData: bufToB64url(response.authenticatorData),
          signature: bufToB64url(response.signature),
          userHandle: response.userHandle ? bufToB64url(response.userHandle) : null,
        },
      };
    });
  }

  function describeError(err) {
    if (!err) return "Passkey request failed.";
    if (err.name === "AbortError" || err.name === "NotAllowedError") {
      return "Passkey prompt cancelled or timed out.";
    }
    if (err.name === "InvalidStateError") {
      return "This device already has a passkey registered for this client.";
    }
    if (err.name === "SecurityError") {
      return "Use the server’s usual HTTPS hostname or localhost for passkeys.";
    }
    if (err.name === "TypeError") return "Could not complete the passkey request. Try again.";
    if (err.message === "csrf") return "This page expired. Reload it to try again.";
    return err.message || "Passkey request failed. Try again.";
  }

  async function post(url, body, csrf) {
    const headers = { "Content-Type": "application/json", "X-BeaconMCP-Mode": "json" };
    if (csrf) headers["X-CSRF-Token"] = csrf;
    const response = await fetch(url, {
      method: "POST", credentials: "same-origin", redirect: "error", headers,
      body: JSON.stringify(body),
    });
    const data = await response.json().catch(() => null);
    if (!response.ok || !data || data.error || data.ok === false) {
      throw new Error(data?.error || "Passkey request failed. Try again.");
    }
    return data;
  }

  async function complete(prompt, base, start, finish, csrf) {
    const { state, options } = await post(base + "/options", start, csrf);
    if (!state || !options?.challenge) throw new Error("Missing passkey challenge. Try again.");
    const credential = await prompt(options);
    const result = await post(base + "/verify", { ...finish, state, credential }, csrf);
    if (result.ok !== true) throw new Error("Passkey verification failed. Try again.");
    return result;
  }

  function signIn(base, start, finish, csrf) {
    return complete(authenticate, base, start, finish, csrf);
  }

  async function enroll(base, body, csrf) {
    const result = await complete(register, base, body, body, csrf);
    if (!result.passkey) throw new Error("Registration could not be confirmed.");
    return result.passkey;
  }

  return {
    signIn, enroll,
    supported: supported,
    register: register,
    authenticate: authenticate,
    describeError: describeError,
    b64urlToBuf: b64urlToBuf,
    bufToB64url: bufToB64url,
  };
})();
