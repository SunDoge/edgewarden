import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import {
  importAccountPublicKey,
  wrapAccountUserKey,
} from "../apps/web/src/lib/services/account-key-rsa.ts";
import {
  bytesToBase64,
  decryptBw,
  deriveMasterKey,
  deriveMasterPasswordHash,
  encryptBw,
} from "../apps/web/src/lib/services/crypto.ts";
import {
  decryptSealedVaultItem,
  sealVaultItem,
  unwrapVaultKey,
  type VaultSymmetricKey,
  vaultCoseKeyId,
  wrapVaultKeyForPassword,
} from "../apps/web/src/lib/services/vault-v2-crypto.ts";

import {
  type LocalAccount,
  type LocalAccountFixture,
  openLocalAccount,
} from "./bw-local-account-fixture.ts";
import { websitePasskey } from "./bw-browser-passkey-smoke.ts";
import {
  createLegacyAttachmentFixture,
  localD1Path,
  localExplorerResult,
} from "./bw-local-attachment-fixture.ts";

async function encryptedLogin(
  name: string,
  username: string,
  password: string,
  uri: string,
  vaultKey: VaultSymmetricKey,
) {
  const encoder = new TextEncoder();
  if (vaultKey.algorithm === "legacy") {
    const encrypt = (value: string) =>
      encryptBw(encoder.encode(value), vaultKey.encKey, vaultKey.macKey);
    return {
      type: 1,
      name: await encrypt(name),
      login: {
        username: await encrypt(username),
        password: await encrypt(password),
        uris: [{ uri: await encrypt(uri), match: 3 }],
      },
    };
  }
  const hash = await crypto.subtle.digest("SHA-256", encoder.encode(uri));
  const item = await sealVaultItem(
    {
      name,
      typeData: {
        type: "login",
        username,
        password,
        httpAuthenticationEnabled: false,
        uris: [
          { uri, match: 3, uriChecksum: bytesToBase64(new Uint8Array(hash)) },
        ],
      },
      fields: [],
      passwordHistory: [],
    },
    vaultKey,
  );
  return { ...item, type: 1, encryptedByKeyId: vaultCoseKeyId(vaultKey) };
}

async function decryptCipherName(
  cipher: { data?: string | null; name?: string | null; key?: string | null },
  vaultKey: VaultSymmetricKey,
): Promise<string> {
  const itemKey = cipher.key
    ? await unwrapVaultKey(cipher.key, vaultKey)
    : vaultKey;
  if (cipher.data) {
    const item = (await decryptSealedVaultItem(cipher.data, itemKey)) as {
      content?: { name?: string };
    };
    const name = item.content?.name;
    assert(typeof name === "string");
    return name;
  }
  assert(itemKey.algorithm === "legacy" && cipher.name);
  return new TextDecoder().decode(
    await decryptBw(cipher.name, itemKey.encKey, itemKey.macKey),
  );
}

async function waitForCondition(
  condition: () => Promise<boolean>,
  message: string,
) {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    if (await condition()) return;
    await delay(250);
  }
  assert.fail(message);
}

async function createNewDeviceEmailFixture(
  server: URL,
  email: string,
  token: string,
  masterPasswordHash: string,
) {
  const settings = await fetch(new URL("/api/admin/email", server), {
    method: "PUT",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({
      enabled: true,
      provider: "cloudflare",
      from: "vault@example.com",
      replyTo: null,
      privacyMode: "minimal",
      newDeviceVerification: true,
      masterPasswordHash,
    }),
  });
  assert.equal(
    settings.status,
    200,
    "Could not enable local device verification",
  );

  const d1Path = await localD1Path(server);
  const update = (sql: string) =>
    localExplorerResult(server, d1Path, { sql, params: [email] });
  await update("UPDATE users SET created_at = 1 WHERE email = ?");

  const delivered = new Set<string>();
  async function waitForCode() {
    let code: string | undefined;
    await waitForCondition(async () => {
      const path = "local/email/sending";
      const messages =
        await localExplorerResult<
          {
            messageId: string;
            subject: string;
            to: string[];
          }[]
        >(server, path);
      const message = messages.find(
        (message) =>
          message.to.includes(email) &&
          message.subject === "Your Edgewarden new device verification code" &&
          !delivered.has(message.messageId),
      );
      if (!message) return false;
      const { text } = await localExplorerResult<{ text?: string }>(
        server,
        `${path}?${new URLSearchParams({ email_id: message.messageId })}`,
      );
      code = /Your verification code is (\d{6})\./.exec(text ?? "")?.[1];
      assert(code, "The captured message did not contain the expected code");
      delivered.add(message.messageId);
      return true;
    }, "No verification email was captured locally");
    assert(code);
    return code;
  }

  return {
    waitForCode,
    allowResend: () =>
      update(
        "UPDATE login_email_codes SET resend_at = 0 WHERE recipient = ? AND purpose = 'new-device'",
      ),
  };
}

export async function verifyBrowserExtension(
  {
    server,
    certificatePath,
    email,
    password,
  }: LocalAccountFixture & { certificatePath: string },
  account: LocalAccount,
  {
    organization,
    verifyNewDevice = false,
    verifyDeviceLogin = false,
    verifyWebsitePasskey = false,
    verifyDeviceRevocation = false,
    verifyLegacyAttachment = false,
    verifyPasswordChange = false,
  }: {
    organization?: { id: string; key: Uint8Array };
    verifyNewDevice?: boolean;
    verifyDeviceLogin?: boolean;
    verifyWebsitePasskey?: boolean;
    verifyDeviceRevocation?: boolean;
    verifyLegacyAttachment?: boolean;
    verifyPasswordChange?: boolean;
  } = {},
) {
  const url = new URL(server);
  assert(url.protocol === "https:" && url.hostname === "127.0.0.1");
  assert(
    [
      verifyNewDevice,
      verifyDeviceLogin,
      verifyWebsitePasskey,
      verifyDeviceRevocation,
      verifyLegacyAttachment,
      verifyPasswordChange,
    ].filter(Boolean).length <= 1,
    "Run each extension verification mode separately",
  );
  const extensionDirectory = process.env.BW_BROWSER_EXTENSION;
  const playwright = process.env.BW_PLAYWRIGHT_PACKAGES;
  assert(
    extensionDirectory,
    "Set BW_BROWSER_EXTENSION to the unpacked extension directory",
  );
  assert(
    playwright,
    "Set BW_PLAYWRIGHT_PACKAGES to a directory containing Playwright",
  );
  const extension = resolve(extensionDirectory);
  const manifest = JSON.parse(
    await readFile(join(extension, "manifest.json"), "utf8"),
  );
  const popupPath = manifest.action?.default_popup;
  assert(popupPath, "The extension manifest does not declare a browser action");

  const { chromium } = createRequire(resolve(playwright, "package.json"))(
    "playwright",
  );
  const cert = new X509Certificate(await readFile(certificatePath));
  const fingerprint = createHash("sha256")
    .update(cert.publicKey.export({ type: "spki", format: "der" }))
    .digest("base64");
  const fixtureUrl = new URL("/__browser-extension-fixture.html", server).href;
  const passkeySite = new URL(fixtureUrl);
  passkeySite.hostname = "localhost";
  const fixtureName = "Edgewarden browser login fixture";
  const fixtureUsername = "fixture-user";
  const fixturePassword = crypto.randomUUID();
  const { masterPasswordHash, vaultKey } = await openLocalAccount(
    { server, email, password },
    account,
  );
  const approverDevice = crypto.randomUUID();
  const passwordLogin = (
    deviceIdentifier: string,
    passwordHash = masterPasswordHash,
  ) =>
    fetch(new URL("/identity/connect/token", server), {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "password",
        client_id: "browser",
        deviceType: "0",
        deviceIdentifier,
        username: email,
        password: passwordHash,
      }),
    });
  const login = await passwordLogin(approverDevice);
  assert.equal(login.status, 200, "Cannot sign in to populate the fixture");
  const { access_token: token } = await login.json();
  const fixtureKey: VaultSymmetricKey = organization
    ? {
        algorithm: "legacy",
        encKey: organization.key.slice(0, 32),
        macKey: organization.key.slice(32),
      }
    : vaultKey;
  const fixture = await encryptedLogin(
    fixtureName,
    fixtureUsername,
    fixturePassword,
    verifyWebsitePasskey ? passkeySite.href : fixtureUrl,
    fixtureKey,
  );
  const headers = {
    authorization: `Bearer ${token}`,
    "content-type": "application/json",
  };
  let collectionIds: string[] = [];
  if (organization) {
    const response = await fetch(
      new URL(`/api/organizations/${organization.id}/collections`, server),
      { headers },
    );
    assert.equal(response.status, 200);
    collectionIds = (await response.json()).data.map(
      (c: { id: string }) => c.id,
    );
    assert.equal(collectionIds.length, 1);
  }
  const created = await fetch(new URL("/api/ciphers", server), {
    method: "POST",
    headers,
    body: JSON.stringify(
      organization
        ? { ...fixture, organizationId: organization.id, collectionIds }
        : fixture,
    ),
  });
  assert.equal(
    created.status,
    200,
    "Cannot create the encrypted login fixture",
  );
  const originalCipher = await created.json();
  const legacyAttachment = verifyLegacyAttachment
    ? await createLegacyAttachmentFixture(
        url,
        token,
        originalCipher.id,
        vaultKey,
      )
    : null;
  const deviceEmail = verifyNewDevice
    ? await createNewDeviceEmailFixture(url, email, token, masterPasswordHash)
    : null;

  function launchProfile(profile: string) {
    return chromium.launchPersistentContext(profile, {
      channel: "chromium",
      headless: false,
      locale: "en-US",
      args: [
        `--load-extension=${extension}`,
        `--disable-extensions-except=${extension}`,
        `--ignore-certificate-errors-spki-list=${fingerprint}`,
      ],
    });
  }

  async function openSelfHostedPopup(
    context: Awaited<ReturnType<typeof launchProfile>>,
    deviceLogin: boolean,
  ) {
    if (!deviceLogin) {
      // Chromium can disable unpacked extensions on runtime.reload unless the
      // browser's developer mode is on. Only this disposable profile is changed.
      const browserTab = await context.newPage();
      await browserTab.goto("chrome://extensions/");
      await browserTab.locator("#devMode").click();
      await browserTab.goto("about:blank");
    }
    const worker =
      context.serviceWorkers()[0] ??
      (await context.waitForEvent("serviceworker"));
    // Seed only the dismissal preferences for the introductory screens in this
    // new profile. The test still uses the extension's own server and login forms.
    await worker.evaluate(() => {
      const { chrome } = globalThis as unknown as {
        chrome: {
          storage: {
            local: { set(values: Record<string, boolean>): Promise<void> };
          };
        };
      };
      return chrome.storage.local.set({
        global_vaultBrowserIntroCarousel_introCarouselDismissed: true,
        global_vaultBrowserDefaultPasswordManagerPrompt_defaultPasswordManagerPromptDismissed: true,
      });
    });
    const popup = new URL(popupPath, worker.url()).href;
    const page = await context.newPage();
    page.setDefaultTimeout(15_000);
    await page.goto(`${popup}#/login`);

    const emailInput = page.getByRole("textbox", { name: /email address/i });
    await emailInput.waitFor({ state: "visible" });

    await page
      .locator('environment-selector button[aria-haspopup="menu"]')
      .press("Enter");
    await page.getByRole("menuitem", { name: /self-hosted/i }).press("Enter");
    await page
      .locator("#self_hosted_env_settings_form_input_base_url")
      .fill(server);
    await page
      .getByRole("button", { name: "Save", exact: true })
      .press("Enter");
    return { popup, page, emailInput };
  }

  const profile = await mkdtemp(
    join(tmpdir(), "edgewarden-extension-profile-"),
  );
  try {
    const context = await launchProfile(profile);
    try {
      const {
        popup,
        page: initialPopup,
        emailInput,
      } = await openSelfHostedPopup(context, verifyDeviceLogin);
      let page = initialPopup;
      const knownDeviceUrl = new URL("/api/devices/knowndevice", server).href;
      if (verifyDeviceLogin) {
        // Register the extension's own identifier through the same password
        // grant used by a device that has previously signed into this server.
        await page.route(
          knownDeviceUrl,
          async (route: any) => {
            const device = route.request().headers()["x-device-identifier"];
            assert(device && device !== approverDevice);
            const registered = await passwordLogin(device);
            assert.equal(
              registered.status,
              200,
              "Could not register the known device",
            );
            await registered.body?.cancel();
            await route.continue();
          },
          { times: 1 },
        );
      }
      async function continueWithEmail(
        nextPage: typeof page,
        input: typeof emailInput,
      ) {
        await input.fill(email);
        await nextPage
          .getByRole("button", { name: "Continue", exact: true })
          .press("Enter");
      }
      async function submitPassword(nextPage: typeof page, value: string) {
        await nextPage.locator('input[type="password"]').fill(value);
        await nextPage
          .getByRole("button", {
            name: /log in with master password|^log in$/i,
          })
          .press("Enter");
      }
      const [deviceDiscovery] = await Promise.all([
        verifyDeviceRevocation ? page.waitForRequest(knownDeviceUrl) : null,
        continueWithEmail(page, emailInput),
      ]);
      if (verifyDeviceLogin) {
        const [createdRequest] = await Promise.all([
          page.waitForResponse(
            (response: { url(): string; request(): { method(): string } }) =>
              new URL(response.url()).pathname.replace(/\/$/, "") ===
                "/api/auth-requests" && response.request().method() === "POST",
          ),
          page.getByTestId("login-with-device-button").press("Enter"),
        ]);
        assert.equal(createdRequest.status(), 200);
        const { id: requestId, publicKey, requestDeviceIdentifier, creationDate } =
          (await createdRequest.json()) as {
            id: string;
            publicKey: string;
            requestDeviceIdentifier: string;
            creationDate: string;
          };
        assert(typeof requestId === "string" && typeof publicKey === "string");
        const readPendingApproval = async () => {
          const response = await fetch(new URL("/api/devices", server), {
            headers: { authorization: `Bearer ${token}` },
            signal: AbortSignal.timeout(5_000),
          });
          assert.equal(response.status, 200);
          const { data } = (await response.json()) as {
            data: {
              identifier: string;
              devicePendingAuthRequest: {
                id: string;
                creationDate: string;
              } | null;
            }[];
          };
          const device = data.find(
            ({ identifier }) => identifier === requestDeviceIdentifier,
          );
          assert(device, "Expected the registered extension in the device list");
          return device.devicePendingAuthRequest;
        };
        assert.deepEqual(await readPendingApproval(), {
          id: requestId,
          creationDate,
        });
        const pendingRequestIds = async () => {
          const response = await fetch(
            new URL("/api/auth-requests/pending", server),
            {
              headers: { authorization: `Bearer ${token}` },
              signal: AbortSignal.timeout(5_000),
            },
          );
          assert.equal(response.status, 200);
          const { data } = (await response.json()) as { data: { id: string }[] };
          return data.map(({ id }) => id);
        };
        assert.deepEqual(await pendingRequestIds(), [requestId]);
        const approved = await fetch(
          new URL(`/api/auth-requests/${requestId}`, server),
          {
            method: "PUT",
            headers: {
              authorization: `Bearer ${token}`,
              "content-type": "application/json",
            },
            body: JSON.stringify({
              deviceIdentifier: approverDevice,
              requestApproved: true,
              key: await wrapAccountUserKey(
                await importAccountPublicKey(publicKey),
                vaultKey,
              ),
            }),
          },
        );
        assert.equal(
          approved.status,
          200,
          "The other device could not approve the request",
        );
        assert.equal(await readPendingApproval(), null);
        assert.deepEqual(await pendingRequestIds(), []);
      } else {
        await submitPassword(page, password);
      }
      if (deviceEmail) {
        const verificationCode = page.locator("#verificationCode");
        await verificationCode.waitFor({ state: "visible" });
        await deviceEmail.waitForCode();
        await deviceEmail.allowResend();
        await page.getByRole("button", { name: /resend code/i }).click();
        await verificationCode.fill(await deviceEmail.waitForCode());
        await page
          .getByRole("button", { name: /continue logging in/i })
          .click();
      }
      await page.waitForURL(/#\/tabs\//, { timeout: 30_000 });
      if (deviceEmail)
        console.log(
          "[bw extension] New-device verification prompt, resend, and sign-in passed",
        );
      await page.goto(`${popup}#/tabs/vault`);
      await page
        .getByText(fixtureName, { exact: true })
        .first()
        .waitFor({ state: "visible" });
      console.log(
        `[bw extension] ${manifest.version} signed in ${verifyDeviceLogin ? "with device" : "with password"} and decrypted the synced ${vaultKey.algorithm === "legacy" ? "V1" : "V2"} item`,
      );
      if (organization) {
        await page.goto(`${popup}#/view-cipher?cipherId=${originalCipher.id}`);
        await page.getByRole("button", { name: "Edit", exact: true }).click();
        await page.waitForURL(/#\/edit-cipher\?/);
        await page
          .getByRole("button", { name: "Add field", exact: true })
          .click();
        await page
          .locator("bit-select[formcontrolname=type] ng-select")
          .click();
        await page.getByRole("option", { name: /Hidden/i }).click();
        await page.locator("#fieldLabel").fill("Recovery code");
        await page.getByRole("button", { name: "Add", exact: true }).click();
        await page
          .getByTestId("custom-hidden-field")
          .fill("test-only-recovery");
        // Another client re-submits the same collections while the editor is open.
        const reassigned = await fetch(
          new URL(`/api/ciphers/${originalCipher.id}/collections_v2`, server),
          { method: "PUT", headers, body: JSON.stringify({ collectionIds }) },
        );
        assert.equal(reassigned.status, 200);
        await page.getByRole("button", { name: "Save", exact: true }).click();
        await page.waitForURL(/#\/view-cipher\?/);
        // Reopen the saved item without a manual sync to exercise the revision returned by PUT.
        await page.getByRole("button", { name: "Edit", exact: true }).click();
        await page.waitForURL(/#\/edit-cipher\?/);
        assert.equal(
          await page.getByTestId("custom-hidden-field").inputValue(),
          "test-only-recovery",
        );
        const notes = "one\ntwo";
        await page.locator('textarea[formcontrolname="notes"]').fill(notes);
        await page.getByRole("button", { name: "Save", exact: true }).click();
        await page.waitForURL(/#\/view-cipher\?/);
        const response = await fetch(
          new URL(`/api/ciphers/${originalCipher.id}`, server),
          { headers },
        );
        assert.equal(response.status, 200);
        const saved = await response.json();
        assert.equal(saved.organizationId, organization.id);
        assert.deepEqual(saved.collectionIds, collectionIds);
        assert.equal(saved.fields?.[0]?.type, 1);
        const itemKey = saved.key
          ? await unwrapVaultKey(saved.key, fixtureKey)
          : fixtureKey;
        assert(itemKey.algorithm === "legacy");
        const decrypt = async (value: string) =>
          new TextDecoder().decode(
            await decryptBw(value, itemKey.encKey, itemKey.macKey),
          );
        assert.equal(await decrypt(saved.fields[0].name), "Recovery code");
        assert.equal(
          await decrypt(saved.fields[0].value),
          "test-only-recovery",
        );
        assert.equal(await decrypt(saved.notes), notes);
        assert.equal(await decrypt(saved.login.password), fixturePassword);
        console.log(
          "[bw extension] Verified consecutive shared login edits, hidden recovery field and notes",
        );
        return;
      }
      if (verifyDeviceLogin) return;
      if (legacyAttachment) {
        type Attachment = { id: string; key: string | null };
        const cipherUrl = new URL(`/api/ciphers/${originalCipher.id}`, server);
        const readAttachments = async () => {
          const response = await fetch(cipherUrl, {
            headers: { authorization: `Bearer ${token}` },
            signal: AbortSignal.timeout(5_000),
          });
          assert.equal(response.status, 200);
          const { attachments } = (await response.json()) as {
            attachments: Attachment[];
          };
          return attachments;
        };
        const before = await readAttachments();
        assert.equal(before.length, 1);
        assert.equal(before[0].id, legacyAttachment.attachmentId);
        assert.equal(before[0].key, null);
        const attachmentsUrl = `${popup}?uilocation=popout#/attachments?cipherId=${originalCipher.id}`;
        await page.goto(attachmentsUrl);
        await page
          .getByRole("button", { name: "Fix encryption", exact: true })
          .click();
        await waitForCondition(async () => {
          const [attachment, ...duplicates] = await readAttachments();
          return (
            attachment?.key != null &&
            attachment.id !== legacyAttachment.attachmentId &&
            duplicates.length === 0
          );
        }, "The extension did not replace the legacy attachment with a keyed attachment");
        const synced = await fetch(
          new URL("/api/sync?excludeDomains=true", server),
          {
            headers: { authorization: `Bearer ${token}` },
            signal: AbortSignal.timeout(5_000),
          },
        );
        assert.equal(synced.status, 200);
        const { ciphers } = (await synced.json()) as {
          ciphers: { id: string; attachments: Attachment[] }[];
        };
        const syncedItem = ciphers.find(({ id }) => id === originalCipher.id);
        assert(syncedItem, "Expected the upgraded item in the second session");
        assert.deepEqual(syncedItem.attachments, await readAttachments());
        await page.goto("about:blank");
        await page.goto(attachmentsUrl);
        const [download] = await Promise.all([
          page.waitForEvent("download"),
          page.locator("app-download-attachment").getByRole("button").click(),
        ]);
        assert.equal(download.suggestedFilename(), legacyAttachment.name);
        assert.deepEqual(
          await readFile(await download.path()),
          legacyAttachment.contents,
        );
        console.log(
          `[bw extension] ${manifest.version} upgraded and synced the legacy attachment, then downloaded identical bytes`,
        );
        return;
      }

      async function reopenPopup(
        path: string,
        ready: (popupPage: typeof page) => {
          waitFor(options: { timeout: number }): Promise<void>;
        },
      ) {
        await waitForCondition(async () => {
          if (page.isClosed()) page = await context.newPage();
          try {
            await page.goto(`${popup}#${path}`, { timeout: 1_000 });
            await ready(page).waitFor({ timeout: 1_000 });
            return true;
          } catch (error) {
            if (
              page.isClosed() ||
              /ERR_BLOCKED_BY_CLIENT|Timeout/i.test(String(error))
            )
              return false;
            throw error;
          }
        }, `The extension did not reopen to ${path} after restarting`);
        page.setDefaultTimeout(15_000);
      }

      if (verifyPasswordChange) {
        const hint = await fetch(new URL("/api/accounts/profile", server), {
          method: "PUT",
          headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ masterPasswordHint: "Old fixture hint" }),
          signal: AbortSignal.timeout(5_000),
        });
        assert.equal(hint.status, 200, "Could not set the original password hint");
        await hint.body?.cancel();
        await changePasswordAndSignBackIn();
        return;
      }

      if (verifyDeviceRevocation) {
        const removedIdentifier =
          deviceDiscovery?.headers()["x-device-identifier"];
        assert(removedIdentifier && removedIdentifier !== approverDevice);
        const retainedProfile = await mkdtemp(
          join(tmpdir(), "edgewarden-extension-retained-"),
        );
        try {
          const retained = await launchProfile(retainedProfile);
          try {
            const {
              popup: retainedPopup,
              page: retainedPage,
              emailInput: retainedEmail,
            } = await openSelfHostedPopup(retained, false);
            const [discovery] = await Promise.all([
              retainedPage.waitForRequest(knownDeviceUrl),
              continueWithEmail(retainedPage, retainedEmail),
            ]);
            const retainedIdentifier =
              discovery.headers()["x-device-identifier"];
            assert(
              retainedIdentifier &&
                ![removedIdentifier, approverDevice].includes(
                  retainedIdentifier,
                ),
            );
            await submitPassword(retainedPage, password);
            await retainedPage.waitForURL(/#\/tabs\//);
            await retainedPage.goto(`${retainedPopup}#/tabs/vault`);
            await retainedPage
              .getByText(fixtureName, { exact: true })
              .first()
              .waitFor({ state: "visible" });

            const headers = {
              authorization: `Bearer ${token}`,
              "content-type": "application/json",
            };
            const listed = await fetch(new URL("/api/devices", server), {
              headers,
            });
            assert.equal(listed.status, 200);
            const { data: devices } = (await listed.json()) as {
              data: { id: string; identifier: string }[];
            };
            const removed = devices.find(
              ({ identifier }) => identifier === removedIdentifier,
            );
            assert(
              removed &&
                devices.some(
                  ({ identifier }) => identifier === retainedIdentifier,
                ),
              "Both extension devices must be registered",
            );
            await Promise.all([
              page.waitForEvent("close"),
              fetch(new URL(`/api/devices/${removed.id}/deactivate`, server), {
                method: "POST",
                headers,
              }).then(async (response) => {
                assert(
                  response.ok,
                  `Device deactivation returned HTTP ${response.status}`,
                );
                await response.body?.cancel();
              }),
            ]);
            await reopenPopup("/login", (popupPage) =>
              popupPage.getByRole("textbox", { name: /email address/i }),
            );
            await page
              .getByText(fixtureName, { exact: true })
              .first()
              .waitFor({ state: "hidden" });

            const nextName = "Item synced after another device was deactivated";
            const nextItem = await fetch(new URL("/api/ciphers", server), {
              method: "POST",
              headers,
              body: JSON.stringify(
                await encryptedLogin(
                  nextName,
                  fixtureUsername,
                  fixturePassword,
                  fixtureUrl,
                  vaultKey,
                ),
              ),
            });
            assert.equal(nextItem.status, 200);
            await nextItem.body?.cancel();
            await retainedPage
              .getByText(nextName, { exact: true })
              .first()
              .waitFor({ state: "visible" });
            console.log(
              "[bw extension] Deactivated extension signed out while the other extension stayed signed in and decrypted a new synced item",
            );
          } finally {
            await retained.close();
          }
        } finally {
          await rm(retainedProfile, { recursive: true, force: true });
        }
        return;
      }

      if (verifyWebsitePasskey) {
        const website = websitePasskey(context, passkeySite, fixtureName);
        const passkey = await website.register();
        const response = await fetch(
          new URL(`/api/ciphers/${originalCipher.id}`, server),
          {
            headers: { authorization: `Bearer ${token}` },
          },
        );
        assert.equal(response.status, 200);
        const updatedCipher = await response.json();
        assert.notEqual(
          updatedCipher.revisionDate,
          originalCipher.revisionDate,
        );
        assert(
          !JSON.stringify(updatedCipher).includes(passkey.id),
          "The server returned a plaintext passkey credential identifier",
        );
        if (vaultKey.algorithm === "legacy")
          assert.equal(updatedCipher.login?.fido2Credentials?.length, 1);
        else assert.notEqual(updatedCipher.data, originalCipher.data);
        console.log(
          "[bw extension] Stored a website passkey on an encrypted login item",
        );
        await changePasswordAndSignBackIn();
        await website.authenticate(passkey);
        console.log(
          "[bw extension] Signed a fresh website challenge after restoring the passkey from sync",
        );
        return;
      }

      await page
        .getByRole("button", { name: `Bitwarden account ${email}` })
        .press("Enter");
      await Promise.all([
        page.waitForEvent("close"),
        page
          .getByRole("button", { name: "Lock now", exact: true })
          .press("Enter"),
      ]);
      await reopenPopup("/lock", (popupPage) =>
        popupPage.getByRole("button", { name: "Unlock", exact: true }),
      );
      const lockedItem = page.getByText(fixtureName, { exact: true }).first();
      await lockedItem.waitFor({ state: "hidden" });
      await page.locator('input[type="password"]').fill(password);
      await page
        .getByRole("button", { name: "Unlock", exact: true })
        .press("Enter");
      await page.waitForURL(/#\/tabs\//);
      await page.goto(`${popup}#/tabs/vault`);
      await lockedItem.waitFor({ state: "visible" });
      console.log(
        "[bw extension] Locked and reopened the synced vault with the master password",
      );

      await page.goto(`${popup}#/autofill`);
      await page.locator("#autofillOnPageLoad").check();
      await page.locator("#defaultAutofill").click();
      await page
        .getByRole("option", { name: "Autofill on page load", exact: true })
        .click();
      const loginPage = await context.newPage();
      await loginPage.route(fixtureUrl, (route: any) =>
        route.fulfill({
          contentType: "text/html",
          body: `<!doctype html><html lang="en"><title>Login fixture</title>
            <form method="post">
              <label>Username <input name="username" autocomplete="username"></label>
              <label>Password <input name="password" type="password" autocomplete="current-password"></label>
              <button type="submit">Sign in</button>
            </form></html>`,
        }),
      );
      await loginPage.goto(fixtureUrl);
      await loginPage.waitForFunction(
        ({ username, password }: { username: string; password: string }) =>
          document.querySelector<HTMLInputElement>("input[name=username]")
            ?.value === username &&
          document.querySelector<HTMLInputElement>("input[name=password]")
            ?.value === password,
        { username: fixtureUsername, password: fixturePassword },
        { timeout: 15_000 },
      );
      console.log(
        "[bw extension] Autofilled both fields on the matching local login form",
      );
      await loginPage.close();

      const newName = "Created in the Bitwarden extension";
      await page.goto(`${popup}#/add-cipher?type=1`);
      const itemName = page.locator('input[formcontrolname="name"]');
      const save = page.getByRole("button", { name: "Save", exact: true });
      await itemName.fill(newName);
      await save.click();
      await page.waitForURL(/#\/view-cipher\?cipherId=/);
      const id = new URLSearchParams(
        new URL(page.url()).hash.split("?")[1],
      ).get("cipherId");
      assert(id && /^[a-f0-9-]{36}$/i.test(id));
      const cipherUrl = `${server}/api/ciphers/${id}`;
      const readCipher = async () => {
        const response = await fetch(cipherUrl, {
          headers: { authorization: `Bearer ${token}` },
        });
        assert.equal(
          response.status,
          200,
          "The extension item is missing from the server",
        );
        return response.json();
      };
      const beforeEdit = await readCipher();
      assert.equal(await decryptCipherName(beforeEdit, vaultKey), newName);
      const viewUrl = `${popup}#/view-cipher?cipherId=${id}`;
      const updatedName = "Edited in the Bitwarden extension";
      await page.getByRole("button", { name: "Edit", exact: true }).click();
      await page.waitForURL(/#\/edit-cipher\?/);
      await itemName.fill(updatedName);
      await save.click();
      await waitForCondition(
        async () =>
          (await decryptCipherName(await readCipher(), vaultKey)) ===
          updatedName,
        "The extension did not save the edited item",
      );
      await page.goto("about:blank");
      await page.goto(`${popup}#/tabs/vault`);
      await page
        .getByText(updatedName, { exact: true })
        .first()
        .waitFor({ state: "visible" });

      await page.goto(viewUrl);
      await page.getByRole("button", { name: "Archive", exact: true }).click();
      await page
        .getByRole("dialog")
        .getByRole("button", { name: "Archive", exact: true })
        .click();
      await page
        .getByRole("button", { name: "Archived", exact: true })
        .waitFor({ state: "visible" });
      await page.goto(`${popup}#/archive`);
      const archivedItem = page
        .locator("bit-item")
        .filter({ hasText: updatedName });
      await archivedItem.waitFor({ state: "visible" });
      assert(
        (await readCipher()).archivedDate,
        "The archived item was not saved",
      );
      await archivedItem.getByRole("button", { name: /options/i }).click();
      await page.getByRole("menuitem", { name: /unarchive/i }).click();
      await archivedItem.waitFor({ state: "hidden" });
      assert(
        !(await readCipher()).archivedDate,
        "The unarchived item was not saved",
      );
      console.log(
        "[bw extension] Archive and unarchive updated the extension and server vaults",
      );

      const attachmentsUrl = `${popup}?uilocation=popout#/attachments?cipherId=${id}`;
      const attachmentPage = await context.newPage();
      attachmentPage.setDefaultTimeout(15_000);
      const filename = "edgewarden-extension-test.txt";
      const contents = Buffer.from(
        "Attachment uploaded by the official browser extension\n",
      );
      await attachmentPage.goto(attachmentsUrl);
      await attachmentPage.locator('input[type="file"]').setInputFiles({
        name: filename,
        mimeType: "text/plain",
        buffer: contents,
      });
      await attachmentPage
        .getByRole("button", { name: "Upload", exact: true })
        .click();
      await waitForCondition(
        async () => (await readCipher()).attachments?.length === 1,
        "Upload did not add an attachment",
      );
      await attachmentPage.goto("about:blank");
      await attachmentPage.goto(attachmentsUrl);
      const downloadButton = attachmentPage
        .locator("app-download-attachment")
        .getByRole("button");
      const [download] = await Promise.all([
        attachmentPage.waitForEvent("download"),
        downloadButton.click(),
      ]);
      assert.equal(download.suggestedFilename(), filename);
      assert.deepEqual(await readFile(await download.path()), contents);
      console.log(
        "[bw extension] Uploaded an attachment and decrypted the downloaded bytes",
      );

      await attachmentPage.close();
      await page.goto(viewUrl);
      await page.getByRole("button", { name: "Delete", exact: true }).click();
      await page
        .getByRole("dialog")
        .getByRole("button", { name: /^(Yes|Delete)$/ })
        .click();
      await waitForCondition(
        async () => Boolean((await readCipher()).deletedDate),
        "The deleted item was not in the trash",
      );
      console.log(
        "[bw extension] Created, edited, and moved an item to the trash",
      );

      async function changePasswordAndSignBackIn() {
        const nextPassword = `Fixture-${crypto.randomUUID()}`;
        const masterKey = await deriveMasterKey(nextPassword, email, 600_000);
        const nextHash = await deriveMasterPasswordHash(
          masterKey,
          nextPassword,
        );
        const protectedKey = await wrapVaultKeyForPassword(vaultKey, masterKey);
        const kdf = { kdfType: 0, iterations: 600_000 };
        await Promise.all([
          fetch(new URL("/api/accounts/password", server), {
            method: "POST",
            headers: {
              authorization: `Bearer ${token}`,
              "content-type": "application/json",
            },
            body: JSON.stringify({
              masterPasswordHash,
              authenticationData: {
                kdf,
                salt: email,
                masterPasswordAuthenticationHash: nextHash,
              },
              unlockData: {
                kdf,
                salt: email,
                masterKeyWrappedUserKey: protectedKey,
              },
            }),
          }).then(async (response) => {
            assert.equal(
              response.status,
              200,
              "Password change did not complete",
            );
            await response.body?.cancel();
          }),
          page.waitForEvent("close"),
        ]);
        await reopenPopup("/login", (popupPage) =>
          popupPage.getByRole("textbox", { name: /email address/i }),
        );
        await page.getByRole("textbox", { name: /email address/i }).fill(email);
        await page
          .getByRole("button", { name: "Continue", exact: true })
          .press("Enter");
        await page.locator('input[type="password"]').fill(nextPassword);
        await page
          .getByRole("button", {
            name: /log in with master password|^log in$/i,
          })
          .press("Enter");
        await page.waitForURL(/#\/tabs\//);
        await page.goto(`${popup}#/tabs/vault`);
        await page
          .getByText(fixtureName, { exact: true })
          .first()
          .waitFor({ state: "visible" });
        console.log(
          "[bw extension] Signed out after a remote password change and decrypted the vault after signing in again",
        );
        if (verifyPasswordChange) {
          const relogin = await passwordLogin(approverDevice, nextHash);
          assert.equal(relogin.status, 200, "Could not inspect the updated account");
          const { access_token: nextToken } = await relogin.json();
          const response = await fetch(new URL("/api/accounts/profile", server), {
            headers: { authorization: `Bearer ${nextToken}` },
            signal: AbortSignal.timeout(5_000),
          });
          assert.equal(response.status, 200);
          const { masterPasswordHint } = await response.json();
          assert.equal(masterPasswordHint, null);
          console.log("[bw extension] Changing the password cleared the previous hint");
        }
      }

      if (!verifyNewDevice) await changePasswordAndSignBackIn();
    } finally {
      await context.close();
    }
  } finally {
    await rm(profile, { recursive: true, force: true });
  }
}
