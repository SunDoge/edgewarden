import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { resolve } from "node:path";

export async function withVirtualAuthenticator(
  server: string,
  certificatePath: string,
  run: (fixture: {
    page: any;
    origin: string;
    bootstrapPage: string;
  }) => Promise<void>,
  hasPrf = false,
) {
  const https = new URL(server);
  assert(https.protocol === "https:" && https.hostname === "127.0.0.1");
  https.hostname = "localhost";
  const origin = https.origin;
  const playwright = process.env.BW_PLAYWRIGHT_PACKAGES;
  assert(
    playwright,
    "Set BW_PLAYWRIGHT_PACKAGES to a directory containing Playwright",
  );
  const require = createRequire(resolve(playwright, "package.json"));
  const { chromium } = require("playwright");
  const cert = new X509Certificate(await readFile(certificatePath));
  const fingerprint = createHash("sha256")
    .update(cert.publicKey.export({ type: "spki", format: "der" }))
    .digest("base64");
  const browser = await chromium.launch({
    ...(process.env.BW_CHROMIUM
      ? { executablePath: process.env.BW_CHROMIUM }
      : {}),
    args: [`--ignore-certificate-errors-spki-list=${fingerprint}`],
  });
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(10_000);
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        ctap2Version: "ctap2_1",
        transport: "usb",
        hasResidentKey: true,
        hasUserVerification: true,
        hasPrf,
        automaticPresenceSimulation: true,
        isUserVerified: true,
      },
    });
    const bootstrapPage = `${origin}/__security-key-smoke.html`;
    await page.route(bootstrapPage, (route: any) =>
      route.fulfill({
        contentType: "text/html",
        body: "<!doctype html><title>Security key fixture</title>",
      }),
    );
    await page.goto(bootstrapPage);

    await run({ page, origin, bootstrapPage });
  } finally {
    await browser.close();
  }
}

export async function verifySecurityKey(
  server: string,
  email: string,
  masterPasswordHash: string,
  certificatePath: string,
) {
  await withVirtualAuthenticator(
    server,
    certificatePath,
    async ({ page, origin, bootstrapPage }) => {
      const call = (path: string, init?: RequestInit) =>
        fetch(new URL(path, origin), {
          ...init,
          signal: AbortSignal.timeout(5_000),
        });
      const device = crypto.randomUUID();
      const login = (extra: Record<string, string> = {}) =>
        call("/identity/connect/token", {
          method: "POST",
          body: new URLSearchParams({
            grant_type: "password",
            client_id: "desktop",
            username: email,
            password: masterPasswordHash,
            deviceIdentifier: device,
            deviceName: "Chromium security key fixture",
            deviceType: "8",
            ...extra,
          }),
        });

      const baseline = await login();
      assert.equal(baseline.status, 200, "Fixture sign-in failed");
      const { access_token } = await baseline.json();
      const headers = {
        authorization: `Bearer ${access_token}`,
        "content-type": "application/json",
      };
      async function registration(path: string, body: object, method = "POST") {
        const response = await call(`/api/two-factor/${path}`, {
          method,
          headers,
          body: JSON.stringify(body),
        });
        assert.equal(
          response.status,
          200,
          `Security key registration step ${path} failed`,
        );
        return response.json();
      }
      const { userVerificationToken } = await registration("get-webauthn", {
        masterPasswordHash,
      });
      const { options, token } = await registration("get-webauthn-challenge", {
        userVerificationToken,
      });
      const deviceResponse = await page.evaluate(async (options: any) => {
        const publicKey =
          PublicKeyCredential.parseCreationOptionsFromJSON(options);
        const credential = await navigator.credentials.create({
          publicKey,
          signal: AbortSignal.timeout(10_000),
        });
        if (!(credential instanceof PublicKeyCredential))
          throw new Error("No security key credential");
        return credential.toJSON();
      }, options);
      await registration(
        "webauthn",
        {
          id: 0,
          name: "Chromium fixture",
          token,
          userVerificationToken,
          deviceResponse,
        },
        "PUT",
      );

      const challenge = async () => {
        const response = await login();
        assert.equal(
          response.status,
          400,
          "The account should require two-step login",
        );
        const { TwoFactorProviders2 } = await response.json();
        const options = TwoFactorProviders2?.["7"];
        assert.equal(options?.rpId, "localhost");
        return Buffer.from(JSON.stringify(options)).toString("base64");
      };
      const fallbackUrl = new URL("/webauthn-fallback-connector.html", origin);
      fallbackUrl.searchParams.set("data", await challenge());
      await page.goto(fallbackUrl.href);
      await page.evaluate(() => {
        window.addEventListener("message", (event) => {
          if (
            event.source === window &&
            event.origin === location.origin &&
            event.data?.command === "webAuthnResult"
          )
            Reflect.set(window, "connectorResult", event.data);
        });
      });
      await page.locator("#remember").check();
      await page.locator("#webauthn-button").click();
      const resultHandle = await page.waitForFunction(() =>
        Reflect.get(window, "connectorResult"),
      );
      const { data, remember } = await resultHandle.jsonValue();
      assert(
        remember,
        "The fallback connector lost the remember-device option",
      );
      const assertion = {
        twoFactorProvider: "7",
        twoFactorToken: data,
        twoFactorRemember: "1",
      };
      assert.equal(
        (await login({ ...assertion, deviceIdentifier: crypto.randomUUID() }))
          .status,
        400,
      );
      const verified = await login(assertion);
      assert.equal(
        verified.status,
        200,
        "Chromium's security key assertion was rejected",
      );
      const verifiedBody = await verified.json();
      assert(
        verifiedBody.TwoFactorToken,
        "A remembered device token was not issued",
      );
      assert.equal(
        (await login(assertion)).status,
        400,
        "The same assertion was accepted twice",
      );
      assert.equal(
        (
          await login({
            twoFactorProvider: "5",
            twoFactorToken: verifiedBody.TwoFactorToken,
          })
        ).status,
        200,
        "The remembered device could not sign in",
      );
      const sync = await call("/api/sync", {
        headers: { authorization: `Bearer ${verifiedBody.access_token}` },
      });
      assert.equal(sync.status, 200);

      const embeddedUrl = new URL("/webauthn-connector.html", origin);
      embeddedUrl.searchParams.set("data", await challenge());
      embeddedUrl.searchParams.set("parent", origin);
      await page.goto(bootstrapPage);
      await page.evaluate(
        ({ url, origin }: { url: string; origin: string }) => {
          const frame = document.createElement("iframe");
          frame.src = url;
          frame.allow = "publickey-credentials-get";
          window.addEventListener("message", (event) => {
            if (
              event.origin === origin &&
              event.source === frame.contentWindow &&
              typeof event.data === "string" &&
              event.data.startsWith("success|")
            )
              Reflect.set(
                window,
                "connectorResult",
                event.data.slice("success|".length),
              );
          });
          document.body.append(frame);
        },
        { url: embeddedUrl.href, origin },
      );
      await page.frameLocator("iframe").locator("#webauthn-button").click();
      const embeddedResult = await page.waitForFunction(() =>
        Reflect.get(window, "connectorResult"),
      );
      assert.equal(
        (
          await login({
            twoFactorProvider: "7",
            twoFactorToken: await embeddedResult.jsonValue(),
          })
        ).status,
        200,
        "The embedded connector assertion was rejected",
      );

      const mobileUrl = new URL("/webauthn-connector.html", origin);
      mobileUrl.searchParams.set("data", await challenge());
      mobileUrl.searchParams.set("deeplinkScheme", "https");
      await page.route(
        "https://bitwarden.com/webauthn-callback?*",
        (route: any) =>
          route.fulfill({
            contentType: "text/html",
            body: "<!doctype html><title>Callback captured locally</title>",
          }),
      );
      await page.goto(mobileUrl.href);
      const [callback] = await Promise.all([
        page.waitForRequest("https://bitwarden.com/webauthn-callback?*"),
        page.locator("#webauthn-button").click(),
      ]);
      const callbackData = new URL(callback.url()).searchParams.get("data");
      assert(callbackData, "The mobile callback did not contain the assertion");
      assert.equal(
        (
          await login({
            twoFactorProvider: "7",
            twoFactorToken: callbackData,
          })
        ).status,
        200,
        "The mobile connector assertion was rejected",
      );

      const iosCallback = "bitwarden://webauthn-callback";
      const iosUrl = new URL("/webauthn-mobile-connector.html", origin);
      iosUrl.searchParams.set("parent", encodeURIComponent(iosCallback));
      iosUrl.searchParams.set("v", "2");
      iosUrl.searchParams.set(
        "data",
        Buffer.from(
          JSON.stringify({
            btnText: "Authenticate WebAuthn",
            btnReturnText: "Return to app",
            headerText: "Two-step login",
            callbackUri: iosCallback,
            data: Buffer.from(await challenge(), "base64").toString("utf8"),
          }),
        ).toString("base64"),
      );
      const iosPage = await page.goto(iosUrl.href);
      assert.equal(iosPage.status(), 200);
      const iosHeaders = iosPage.headers();
      assert.equal(iosHeaders["cache-control"], "no-store");
      assert.equal(iosHeaders["referrer-policy"], "no-referrer");
      assert.match(iosHeaders["content-security-policy"], /frame-ancestors 'none'/);
      const iosButton = page.getByRole("button", {
        name: "Authenticate WebAuthn",
      });
      const cdp = await page.context().newCDPSession(page);
      let navigationTimeout: ReturnType<typeof setTimeout> | undefined;
      try {
        await cdp.send("Page.enable");
        // The app scheme has no network request for Playwright to intercept.
        const navigation = new Promise<string>((resolve, reject) => {
          const onNavigation = ({ url }: { url: string }) => {
            if (url.startsWith(`${iosCallback}?`)) resolve(url);
          };
          cdp.on("Page.frameRequestedNavigation", onNavigation);
          cdp.on("Page.frameScheduledNavigation", onNavigation);
          navigationTimeout = setTimeout(
            () => reject(new Error("No iOS security key callback navigation")),
            10_000,
          );
        });
        const [callbackUrl] = await Promise.all([navigation, iosButton.click()]);
        const iosAssertion = new URL(callbackUrl).searchParams.get("data");
        assert(iosAssertion, "The iOS callback did not contain the assertion");
        assert.equal(
          (
            await login({
              twoFactorProvider: "7",
              twoFactorToken: iosAssertion,
            })
          ).status,
          200,
          "The iOS connector assertion was rejected",
        );
      } finally {
        clearTimeout(navigationTimeout);
        await cdp.detach();
      }
      console.log(
        "[bw security key] Verified Chromium enrollment, standalone and embedded connectors, Android HTTPS and iOS app callbacks, one-time assertions, and device trust",
      );
    },
  );
}
