(() => {
  const button = document.querySelector("#webauthn-button");
  const status = document.querySelector("#message");
  const remember = document.querySelector("#remember");
  const rememberLabel = document.querySelector("#remember-label");
  const params = new URLSearchParams(location.search);
  const embedded = window.parent !== window;
  const extensionProtocols = new Set([
    "chrome-extension:",
    "moz-extension:",
    "safari-web-extension:",
  ]);
  const chinese = (params.get("locale") ?? navigator.language).startsWith("zh");
  const labels = chinese
    ? {
        title: "安全密钥验证 · Edgewarden",
        use: "使用安全密钥",
        pending: "等待读取安全密钥…",
        success: "安全密钥已验证。请返回 Bitwarden。",
        failure: "无法读取安全密钥。请重试。",
        invalid: "登录请求无效。请从 Bitwarden 重新登录。",
        return: "返回 Bitwarden",
        remember: "记住此设备 30 天",
      }
    : {
        title: "Security key verification · Edgewarden",
        use: "Use security key",
        pending: "Waiting for your security key…",
        success: "Security key verified. Return to Bitwarden.",
        failure: "Could not read the security key. Try again.",
        invalid: "Invalid sign-in request. Start again from Bitwarden.",
        return: "Return to Bitwarden",
        remember: "Remember this device for 30 days",
      };
  document.documentElement.lang = chinese ? "zh-CN" : "en";
  document.title = labels.title;
  button.textContent = buttonLabel("btnText", labels.use);

  function buttonLabel(name, fallback) {
    const value = params.get(name);
    if (!value) return fallback;
    try {
      return decodeURIComponent(value).slice(0, 128);
    } catch {
      return fallback;
    }
  }

  function showStatus(text) {
    status.hidden = !text;
    status.textContent = text;
  }
  if (rememberLabel) rememberLabel.textContent = labels.remember;

  function fromBase64(text) {
    return Uint8Array.from(
      atob(text.replaceAll(" ", "+").replaceAll("-", "+").replaceAll("_", "/")),
      (c) => c.charCodeAt(0),
    );
  }

  function toBase64Url(buffer) {
    return btoa(
      Array.from(new Uint8Array(buffer), (byte) =>
        String.fromCharCode(byte),
      ).join(""),
    )
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replace(/=+$/, "");
  }

  function callerOrigin() {
    const value = params.get("parent");
    if (!value) return null;
    const parentUrl = new URL(
      value.includes("://") ? value : decodeURIComponent(value),
    );
    if (parentUrl.origin === location.origin) return parentUrl.origin;
    if (extensionProtocols.has(parentUrl.protocol))
      return `${parentUrl.protocol}//${parentUrl.host}`;
    if (parentUrl.protocol === "file:") return "null";
    return null;
  }

  function readRequest() {
    const encoded = params.get("data");
    if (!encoded || encoded.length > 16384) throw new Error(labels.invalid);
    const parsed = JSON.parse(new TextDecoder().decode(fromBase64(encoded)));
    const body = typeof parsed === "string" ? JSON.parse(parsed) : parsed;
    const modern = params.get("v") !== "1";
    const wrapped = body.data ?? body;
    const options =
      typeof wrapped === "string"
        ? JSON.parse(wrapped)
        : (wrapped.Challenge?.options ??
          wrapped.challenge?.options ??
          wrapped.options ??
          wrapped);
    const parentOrigin = callerOrigin();
    const scheme = params.get("deeplinkScheme")?.toLowerCase();
    const mobile =
      !embedded &&
      !remember &&
      modern &&
      (scheme || body.mobile === true || body.callbackUri);
    if (!embedded && !remember && !mobile) throw new Error(labels.invalid);
    if (embedded && (remember || !parentOrigin))
      throw new Error(labels.invalid);
    if (
      !options ||
      !Array.isArray(options.allowCredentials) ||
      options.allowCredentials.length === 0
    )
      throw new Error(labels.invalid);
    const publicKey = {
      challenge: fromBase64(options.challenge),
      rpId: options.rpId,
      timeout: 60_000,
      userVerification: "required",
      allowCredentials: options.allowCredentials.map(({ id, transports }) => ({
        id: fromBase64(id),
        type: "public-key",
        transports,
      })),
    };
    return {
      parentOrigin,
      publicKey,
      mobileLabels: mobile ? body : null,
      callback: mobile
        ? scheme === "https"
          ? "https://bitwarden.com/webauthn-callback"
          : "bitwarden://webauthn-callback"
        : null,
    };
  }

  function serializeAssertion(credential) {
    const response = credential.response;
    return JSON.stringify({
      id: credential.id,
      rawId: toBase64Url(credential.rawId),
      type: credential.type,
      extensions: credential.getClientExtensionResults(),
      response: {
        authenticatorData: toBase64Url(response.authenticatorData),
        clientDataJson: toBase64Url(response.clientDataJSON),
        signature: toBase64Url(response.signature),
        ...(response.userHandle
          ? { userHandle: toBase64Url(response.userHandle) }
          : {}),
      },
    });
  }

  function start({ parentOrigin, publicKey, callback, mobileLabels }) {
    let operation;
    let completed = false;
    if (typeof mobileLabels?.btnText === "string" && mobileLabels.btnText) {
      button.textContent = mobileLabels.btnText.slice(0, 128);
    }
    // Electron file origins are opaque. The framing policy isolates this case
    // from arbitrary web pages, and results go only to the actual parent window.
    const postToParent = (message) => {
      window.parent.postMessage(
        message,
        parentOrigin === "null" ? "*" : parentOrigin,
      );
    };
    button.disabled = false;
    button.onclick = async () => {
      if (operation || completed) return;
      const attempt = new AbortController();
      operation = attempt;
      showStatus(buttonLabel("btnAwaitingInteractionText", labels.pending));
      button.disabled = true;
      try {
        const credential = await navigator.credentials.get({
          publicKey,
          signal: attempt.signal,
        });
        if (!credential || attempt.signal.aborted) return;
        const data = serializeAssertion(credential);
        completed = true;
        showStatus(labels.success);
        if (remember) {
          remember.disabled = true;
          window.postMessage(
            { command: "webAuthnResult", data, remember: remember.checked },
            location.origin,
          );
        } else if (callback) {
          const target = new URL(callback);
          target.searchParams.set("data", data);
          button.textContent =
            (typeof mobileLabels?.btnReturnText === "string" &&
              mobileLabels.btnReturnText.slice(0, 128)) ||
            labels.return;
          button.disabled = false;
          button.onclick = () => location.replace(target.href);
          location.replace(target.href);
        } else {
          postToParent(`success|${data}`);
        }
      } catch {
        if (!attempt.signal.aborted) {
          showStatus(labels.failure);
          if (embedded) postToParent(`error|${labels.failure}`);
        }
      } finally {
        if (operation === attempt) operation = undefined;
        if (!completed) button.disabled = false;
      }
    };
    if (embedded) {
      window.addEventListener("message", (event) => {
        if (event.source !== window.parent || event.origin !== parentOrigin)
          return;
        if (event.data === "stop") {
          operation?.abort();
          showStatus("");
        }
      });
      postToParent("info|ready");
    }
  }

  try {
    if (!navigator.credentials) throw new Error(labels.failure);
    start(readRequest());
  } catch {
    showStatus(labels.invalid);
  }
})();
