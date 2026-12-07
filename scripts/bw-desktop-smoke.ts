import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import {
  decryptBw,
  decryptBwFileData,
  encryptBw,
  encryptBwFileData,
} from "../apps/web/src/lib/services/crypto.ts";
import { calcTotpNow } from "../apps/web/src/lib/services/totp.ts";
import {
  sealVaultItem,
  unwrapVaultKey,
  vaultCoseKeyId,
} from "../apps/web/src/lib/services/vault-v2-crypto.ts";
import {
  type LocalAccount,
  type LocalAccountFixture,
  openLocalAccount,
} from "./bw-local-account-fixture.ts";

const run = promisify(execFile);

export async function verifyDesktop(
  {
    server,
    certificatePath,
    email,
    password,
  }: LocalAccountFixture & { certificatePath: string },
  account: LocalAccount,
) {
  const url = new URL(server);
  assert(url.protocol === "https:" && url.hostname === "127.0.0.1");
  const desktop = process.env.BW_DESKTOP_BINARY;
  const playwright = process.env.BW_PLAYWRIGHT_PACKAGES;
  assert(
    desktop,
    "Set BW_DESKTOP_BINARY to the extracted Linux Bitwarden executable",
  );
  assert(
    playwright,
    "Set BW_PLAYWRIGHT_PACKAGES to a directory containing Playwright",
  );
  const { chromium } = createRequire(resolve(playwright, "package.json"))(
    "playwright",
  );
  const cert = new X509Certificate(await readFile(certificatePath));
  const fingerprint = createHash("sha256")
    .update(cert.publicKey.export({ type: "spki", format: "der" }))
    .digest("base64");
  const { masterPasswordHash, vaultKey } = await openLocalAccount(
    { server, email, password },
    account,
  );

  const passwordGrant = (extra?: Record<string, string>) =>
    fetch(new URL("/identity/connect/token", server), {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "password",
        client_id: "desktop",
        deviceType: "6",
        deviceIdentifier: crypto.randomUUID(),
        username: email,
        password: masterPasswordHash,
        ...extra,
      }),
      signal: AbortSignal.timeout(5000),
    });
  const login = await passwordGrant();
  assert.equal(
    login.status,
    200,
    "Cannot sign in to populate the desktop fixture",
  );
  const { access_token: token } = await login.json();
  const jsonRequest = (path: string, body: object, method = "POST") =>
    fetch(new URL(path, server), {
      method,
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(5000),
    });
  const name = "Edgewarden desktop fixture";
  const encoder = new TextEncoder();
  const note =
    vaultKey.algorithm === "legacy"
      ? {
          name: await encryptBw(
            encoder.encode(name),
            vaultKey.encKey,
            vaultKey.macKey,
          ),
          secureNote: { type: 0 },
        }
      : {
          ...(await sealVaultItem(
            { name, typeData: { type: "secureNote", secureNoteType: 0 } },
            vaultKey,
          )),
          encryptedByKeyId: vaultCoseKeyId(vaultKey),
        };
  const created = await jsonRequest("/api/ciphers", {
    type: 2,
    ...note,
  });
  assert.equal(created.status, 200, "Cannot create the encrypted desktop note");
  const { id, key: wrappedItemKey } = await created.json();
  const itemKey = wrappedItemKey
    ? await unwrapVaultKey(wrappedItemKey, vaultKey)
    : vaultKey;
  assert(
    itemKey.algorithm === "legacy",
    "The desktop fixture needs a legacy attachment item key",
  );
  const encrypt = (value: Uint8Array) =>
    encryptBw(value, itemKey.encKey, itemKey.macKey);
  const filename = "edgewarden-desktop-test.txt";
  const contents = encoder.encode("Edgewarden desktop attachment fixture\n");
  const attachmentKey = crypto.getRandomValues(new Uint8Array(64));
  const ciphertext = await encryptBwFileData(
    contents,
    attachmentKey.slice(0, 32),
    attachmentKey.slice(32),
  );
  const attachment = await jsonRequest(`/api/ciphers/${id}/attachment/v2`, {
    fileName: await encrypt(encoder.encode(filename)),
    fileSize: ciphertext.length,
    key: await encrypt(attachmentKey),
  });
  assert.equal(attachment.status, 200, "Cannot prepare the desktop attachment");
  const { url: directUploadUrl, attachmentId: seededAttachmentId } =
    await attachment.json();
  assert(typeof seededAttachmentId === "string");
  const uploadUrl = new URL(directUploadUrl, server);
  assert.equal(uploadUrl.origin, url.origin);
  const body = new FormData();
  body.set("data", new Blob([new Uint8Array(ciphertext)]), filename);
  const upload = await fetch(uploadUrl, {
    method: "POST",
    body,
    signal: AbortSignal.timeout(5000),
  });
  assert.equal(upload.status, 201, "Cannot populate the desktop attachment");
  const setup = await jsonRequest("/api/two-factor/get-authenticator", {
    masterPasswordHash,
  });
  assert.equal(setup.status, 200, "Cannot prepare the TOTP fixture");
  const {
    authenticator: { key },
    userVerificationToken,
  } = await setup.json();
  const currentCode = async () => {
    // Leave enough time for the renderer and Worker to submit the current code.
    const remainingMs = 30_000 - (Date.now() % 30_000);
    if (remainingMs < 3000) await delay(remainingMs + 50);
    const totp = await calcTotpNow(key);
    assert(totp, "Cannot calculate the fixture's TOTP code");
    return totp.code;
  };
  const enabled = await jsonRequest(
    "/api/two-factor/authenticator",
    {
      key,
      token: await currentCode(),
      userVerificationToken,
    },
    "PUT",
  );
  assert.equal(
    enabled.status,
    200,
    "Cannot enable TOTP on the desktop fixture",
  );

  const profile = await mkdtemp(join(tmpdir(), "edgewarden-desktop-"));
  const privateHome = join(profile, "home");
  const appData = join(profile, "data");
  const artifactsDir = join(profile, "downloads");
  const authority = join(profile, "xauthority");
  const displayFile = join(profile, "display");
  try {
    await Promise.all([
      mkdir(privateHome),
      mkdir(appData),
      mkdir(artifactsDir),
    ]);
    // The release registers browser integration outside its app data directory.
    // Mount a disposable home and keep the host filesystem read-only.
    const app = spawn(
      "xvfb-run",
      [
        "-a",
        "-f",
        authority,
        "sh",
        "-c",
        'ulimit -c 0; printf "%s\\n" "$DISPLAY" > "$1"; shift; exec "$@"',
        "desktop-display",
        displayFile,
        "bwrap",
        "--die-with-parent",
        "--unshare-pid",
        "--ro-bind",
        "/",
        "/",
        "--dev-bind",
        "/dev",
        "/dev",
        "--proc",
        "/proc",
        "--bind",
        profile,
        profile,
        "--bind",
        privateHome,
        homedir(),
        "--chdir",
        profile,
        "--unsetenv",
        "DBUS_SESSION_BUS_ADDRESS",
        "--unsetenv",
        "XDG_RUNTIME_DIR",
        "--setenv",
        "TMPDIR",
        profile,
        "--setenv",
        "BITWARDEN_APPDATA_DIR",
        appData,
        "--setenv",
        "BITWARDEN_IPC_SOCKET_DIR",
        profile,
        "--",
        resolve(desktop),
        "--no-sandbox",
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
        `--ignore-certificate-errors-spki-list=${fingerprint}`,
      ],
      { stdio: "ignore", detached: true },
    );
    let launchError: Error | undefined;
    app.on("error", (error) => {
      launchError = error;
    });
    const exited = new Promise<void>((finish) =>
      app.once("close", () => finish()),
    );
    try {
      let port = "";
      const deadline = Date.now() + 15_000;
      while (!port && Date.now() < deadline) {
        if (launchError) throw launchError;
        assert.equal(
          app.exitCode,
          null,
          "The isolated Bitwarden desktop app exited",
        );
        const endpoint = await readFile(
          join(appData, "DevToolsActivePort"),
          "utf8",
        ).catch(() => "");
        port = endpoint.split("\n")[0];
        if (!port) await delay(200);
      }
      assert.match(
        port,
        /^\d+$/,
        "The desktop renderer did not expose a local automation endpoint",
      );
      const endpoint = `http://127.0.0.1:${port}`;
      let browser = await chromium.connectOverCDP(endpoint, { artifactsDir });
      try {
        const context = browser.contexts()[0];
        let page =
          context.pages()[0] ??
          (await context.waitForEvent("page", { timeout: 15_000 }));
        page.setDefaultTimeout(15_000);
        await page
          .getByRole("button", { name: "bitwarden.com", exact: true })
          .click();
        await page.getByRole("menuitem", { name: /self-hosted/i }).click();
        await page
          .locator("#self_hosted_env_settings_form_input_base_url")
          .fill(server);
        await page.getByRole("button", { name: "Save", exact: true }).click();
        await page.getByRole("textbox", { name: /email address/i }).fill(email);
        await page
          .getByRole("button", { name: "Continue", exact: true })
          .click();
        await page.locator('input[type="password"]').fill(password);
        await page
          .getByRole("button", {
            name: /log in with master password|^log in$/i,
          })
          .click();
        const codeInput = page.getByRole("textbox", {
          name: /verification code/i,
        });
        await codeInput.waitFor({ state: "visible" });
        await codeInput.fill(await currentCode());
        await page
          .getByRole("button", { name: "Continue logging in", exact: true })
          .click();
        const getItem = () => page.getByText(name, { exact: true }).first();
        await getItem().waitFor({ state: "visible" });
        console.log(
          `[bw desktop] Signed in with TOTP and decrypted the synced ${vaultKey.algorithm === "legacy" ? "V1" : "V2"} note`,
        );
        const display = (await readFile(displayFile, "utf8")).trim();
        assert.match(
          display,
          /^:\d+$/,
          "Could not identify the private X display",
        );
        const nativeEnv = {
          ...process.env,
          DISPLAY: display,
          XAUTHORITY: authority,
        };
        // Electron's native menu accelerator needs a key event from the display.
        const rendererRestart = page.waitForEvent("crash", { timeout: 15_000 });
        await run(
          "xdotool",
          [
            "search",
            "--onlyvisible",
            "--name",
            "^Bitwarden",
            "windowfocus",
            "key",
            "ctrl+l",
          ],
          {
            env: nativeEnv,
            timeout: 5000,
          },
        );
        await rendererRestart;
        // Lock clears in-memory keys by restarting the renderer.
        const lockDeadline = Date.now() + 20_000;
        let lockUrl: string | undefined;
        while (!lockUrl && Date.now() < lockDeadline) {
          const targets = await fetch(`${endpoint}/json/list`, {
            signal: AbortSignal.timeout(1000),
          }).then((response) => response.json());
          lockUrl = targets.find(
            ({ type, url }: { type: string; url: string }) =>
              type === "page" && /#\/lock(?:[/?]|$)/.test(url),
          )?.url;
          if (!lockUrl) await delay(200);
        }
        assert(lockUrl, "The desktop renderer did not reach the lock screen");
        await browser.close();
        browser = await chromium.connectOverCDP(endpoint, { artifactsDir });
        const reloaded = browser.contexts()[0];
        page =
          reloaded.pages()[0] ??
          (await reloaded.waitForEvent("page", { timeout: 15_000 }));
        page.setDefaultTimeout(15_000);
        await page.waitForURL(/#\/lock(?:[/?]|$)/);
        const unlock = page.getByRole("button", {
          name: /^unlock(?: with master password)?$/i,
        });
        await unlock.waitFor({ state: "visible" });
        await page.locator('input[type="password"]').fill(password);
        await unlock.click();
        await getItem().waitFor({ state: "visible" });
        console.log(
          "[bw desktop] Locked and reopened the vault with the master password",
        );
        const noteRow = page
          .getByRole("row")
          .filter({ has: page.getByText(name, { exact: true }) });
        await noteRow
          .getByRole("button", { name: "More options", exact: true })
          .click();
        await page
          .getByRole("menuitem", { name: "Attachments", exact: true })
          .click();
        const pendingDownload = page.waitForEvent("download", {
          timeout: 15_000,
        });
        const downloadButton = page
          .locator("app-download-attachment")
          .getByRole("button");
        const [download] = await Promise.all([
          pendingDownload,
          downloadButton
            .click()
            .then(() =>
              run(
                "xdotool",
                [
                  "search",
                  "--sync",
                  "--onlyvisible",
                  "--name",
                  "^blob:file://",
                  "windowfocus",
                  "key",
                  "--clearmodifiers",
                  "alt+s",
                ],
                { env: nativeEnv, timeout: 10_000 },
              ),
            ),
        ]);
        assert.equal(download.suggestedFilename(), filename);
        assert.deepEqual(
          await readFile(await download.path()).catch(
            (error: NodeJS.ErrnoException) => {
              if (error.code !== "ENOENT") throw error;
              return readFile(join(privateHome, filename));
            },
          ),
          Buffer.from(contents),
        );
        console.log(
          "[bw desktop] Downloaded and decrypted the synced attachment",
        );
        const dialog = page.getByRole("dialog");
        const uploadedFilename = "uploaded-from-bitwarden.txt";
        await dialog.locator('input[type="file"]').setInputFiles({
          name: uploadedFilename,
          mimeType: "text/plain",
          buffer: Buffer.from(contents),
        });
        await dialog
          .getByRole("button", { name: "Upload", exact: true })
          .click();
        await dialog.waitFor({ state: "hidden" });
        const observer = await passwordGrant({
          twoFactorProvider: "0",
          twoFactorToken: await currentCode(),
        });
        assert.equal(
          observer.status,
          200,
          "Cannot verify the upload after enabling TOTP",
        );
        const { access_token: observerToken } = await observer.json();
        const refreshed = await fetch(new URL(`/api/ciphers/${id}`, server), {
          headers: { authorization: `Bearer ${observerToken}` },
          signal: AbortSignal.timeout(5000),
        });
        assert.equal(refreshed.status, 200);
        const { attachments } = await refreshed.json();
        assert.equal(attachments?.length, 2);
        const uploaded = attachments.find(
          ({ id }: { id: string }) => id !== seededAttachmentId,
        );
        assert(uploaded);
        const metadata = await fetch(
          new URL(`/api/ciphers/${id}/attachment/${uploaded.id}`, server),
          {
            headers: { authorization: `Bearer ${observerToken}` },
            signal: AbortSignal.timeout(5000),
          },
        );
        assert.equal(metadata.status, 200);
        const uploadedFile = await metadata.json();
        const uploadedName = await decryptBw(
          uploadedFile.fileName,
          itemKey.encKey,
          itemKey.macKey,
        );
        assert.equal(new TextDecoder().decode(uploadedName), uploadedFilename);
        const uploadedKey = await decryptBw(
          uploadedFile.key,
          itemKey.encKey,
          itemKey.macKey,
        );
        assert.equal(uploadedKey.length, 64);
        const downloadUrl = new URL(uploadedFile.url, server);
        assert.equal(downloadUrl.origin, url.origin);
        const encrypted = await fetch(downloadUrl, {
          signal: AbortSignal.timeout(5000),
        });
        assert.equal(encrypted.status, 200);
        const plain = await decryptBwFileData(
          new Uint8Array(await encrypted.arrayBuffer()),
          uploadedKey.slice(0, 32),
          uploadedKey.slice(32),
        );
        assert.deepEqual(plain, contents);
        console.log(
          "[bw desktop] Edgewarden decrypted the attachment uploaded from the desktop app",
        );
      } finally {
        await browser.close();
      }
    } finally {
      if (app.pid && app.exitCode === null && app.signalCode === null)
        process.kill(-app.pid, "SIGTERM");
      await exited;
    }
  } finally {
    await rm(profile, { recursive: true, force: true });
  }
}
