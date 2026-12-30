import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { resolve } from "node:path";

export async function verifyWebVault({
  server,
  certificatePath,
  email,
  password,
  recipientEmail,
  legacyShare,
}: {
  server: string;
  certificatePath: string;
  email: string;
  password: string;
  recipientEmail: string;
  legacyShare?(name: string): Promise<{
    organizationId: string;
    memberEmail: string;
    cipherId: string;
    attachmentId: string;
    name: string;
    contents: Buffer;
  }>;
}) {
  assert.equal(new URL(server).hostname, "127.0.0.1");
  const packages = process.env.BW_PLAYWRIGHT_PACKAGES;
  assert(
    packages,
    "Set BW_PLAYWRIGHT_PACKAGES to a directory containing Playwright",
  );
  const { chromium } = createRequire(resolve(packages, "package.json"))(
    "playwright",
  );
  const certificate = new X509Certificate(await readFile(certificatePath));
  const fingerprint = createHash("sha256")
    .update(certificate.publicKey.export({ type: "spki", format: "der" }))
    .digest("base64");
  const browser = await chromium.launch({
    executablePath: process.env.BW_CHROMIUM,
    args: [`--ignore-certificate-errors-spki-list=${fingerprint}`],
  });
  try {
    const primary = await browser.newPage();
    const other = await (await browser.newContext()).newPage();
    await primary.clock.install();
    async function signIn(page: typeof primary, account = email) {
      page.setDefaultTimeout(15_000);
      page.setDefaultNavigationTimeout(15_000);
      if (new URL(page.url()).pathname !== "/login")
        await page.goto(`${server}/login`);
      await page.getByLabel("Email address", { exact: true }).fill(account);
      await page.getByLabel("Master password", { exact: true }).fill(password);
      await page
        .getByRole("button", { name: "Unlock vault", exact: true })
        .click();
      await page.waitForURL(`${server}/vault`);
      await page
        .getByRole("button", { name: "New item", exact: true })
        .waitFor();
    }

    const original = "Browser acceptance item";
    const updatedWhileOffline = "Edited while the first browser was offline";
    const serverWinner = "Saved by the second browser";
    const staleDraft = "Unsaved first-browser draft";
    const item = (page: typeof primary, name: string) =>
      page.getByRole("button", { name: new RegExp(name) });
    const nameInput = (page: typeof primary) =>
      page.getByLabel("Item name", { exact: true });
    const save = (page: typeof primary) =>
      page.getByRole("button", { name: "Save", exact: true }).click();
    async function edit(page: typeof primary, name: string, next: string) {
      await item(page, name).click();
      await page.getByTitle("Edit", { exact: true }).click();
      await nameInput(page).fill(next);
    }

    await signIn(primary);
    await primary
      .getByRole("button", { name: "New item", exact: true })
      .click();
    await nameInput(primary).fill(original);
    const qr = primary.waitForEvent("filechooser");
    await primary
      .getByRole("button", { name: "Scan QR code", exact: true })
      .click();
    await (await qr).setFiles(
      resolve(import.meta.dirname, "fixtures/web-vault-totp.png"),
    );
    await primary.waitForFunction(() =>
      Array.from(document.querySelectorAll("input")).some(
        ({ value }) =>
          value.startsWith("otpauth://totp/Edgewarden%20Smoke?") &&
          new URL(value).searchParams.get("secret")?.length === 32,
      ),
    );
    const created = primary.waitForResponse(
      (response: any) =>
        new URL(response.url()).pathname === "/api/ciphers" &&
        response.request().method() === "POST",
    );
    await save(primary);
    const creation = await created;
    assert.equal(creation.status(), 200);
    const cipher = await creation.json();
    await item(primary, original).waitFor();
    await item(primary, original).click();
    await primary
      .getByRole("button", { name: "Copy verification code", exact: true })
      .waitFor();
    await primary.getByText(/^\d{3} \d{3}$/).waitFor();
    console.log(
      "[web vault] Imported a real TOTP QR image and generated a verification code",
    );
    await signIn(other);
    await item(other, original).waitFor();

    await primary.context().setOffline(true);
    await primary.clock.fastForward("15:01");
    await primary.waitForURL(`${server}/vault/unlock?reason=timeout`);
    await primary.getByLabel("Master password", { exact: true }).fill(password);
    await primary
      .getByRole("button", { name: "Unlock vault", exact: true })
      .click();
    await primary.waitForURL(`${server}/vault`);
    await item(primary, original).waitFor();
    assert.equal(await primary.evaluate(() => navigator.onLine), false);
    console.log("[web vault] Reopened the encrypted local vault while offline");

    await edit(other, original, updatedWhileOffline);
    await save(other);
    await item(other, updatedWhileOffline).waitFor();
    assert(await item(primary, original).isVisible());
    await primary.context().setOffline(false);
    await item(primary, updatedWhileOffline).waitFor();
    console.log(
      "[web vault] Reconciled the other browser's edit after reconnecting",
    );

    await edit(primary, updatedWhileOffline, staleDraft);
    await edit(other, updatedWhileOffline, serverWinner);
    await save(other);
    await item(other, serverWinner).waitFor();
    await item(primary, serverWinner).waitFor();
    const rejected = primary.waitForResponse(
      (response: any) =>
        new URL(response.url()).pathname === `/api/ciphers/${cipher.id}` &&
        response.request().method() === "PUT",
    );
    await save(primary);
    assert.equal((await rejected).status(), 409);
    assert.equal(await nameInput(primary).inputValue(), staleDraft);
    await primary.getByRole("button", { name: "Cancel", exact: true }).click();
    await item(primary, serverWinner).waitFor();
    console.log(
      "[web vault] Rejected a stale edit and retained both the draft and the saved item",
    );

    const exportPassword = `Fixture-${crypto.randomUUID()}`;
    const transfer = (page: typeof primary) =>
      page.locator('a[href="/vault/import-export"]').click();
    await transfer(other);
    await other
      .getByLabel("Export password", { exact: true })
      .fill(exportPassword);
    await other
      .getByLabel("Confirm export password", { exact: true })
      .fill(exportPassword);
    await other
      .getByRole("button", { name: "Export data", exact: true })
      .click();
    const download = other.waitForEvent("download");
    await other
      .getByRole("button", { name: "Confirm export", exact: true })
      .click();
    const exportFile = await download;
    const exported = await readFile(await exportFile.path());
    assert.equal(JSON.parse(exported.toString()).passwordProtected, true);
    assert(!exported.includes(serverWinner));

    const sendOwner = await browser.newPage({ timezoneId: "Asia/Hong_Kong" });
    await signIn(sendOwner);
    await sendOwner.locator('a[href="/vault/sends"]').click();
    await sendOwner.locator('button[aria-label="New Send"]').click();
    const sendName = sendOwner.getByLabel("Send name", { exact: true });
    const sendExpiration = sendOwner.getByLabel("Expiration date", {
      exact: true,
    });
    const sendDeletion = sendOwner.getByLabel("Deletion date", { exact: true });
    const sendTitle = "Send with an expiration date";
    const expiresAt = Math.floor(Date.now() / 60_000) * 60_000 + 86_400_000;
    const hongKongDate = (date: number) =>
      new Date(date + 8 * 3_600_000).toISOString().slice(0, 16);
    await sendName.fill(sendTitle);
    await sendOwner
      .getByLabel("Text content", { exact: true })
      .fill("Private text");
    await sendExpiration.fill(hongKongDate(expiresAt));
    const waitForSendMutation = (path: string, method: string) =>
      sendOwner.waitForResponse(
        (response: { url(): string; request(): { method(): string } }) =>
          new URL(response.url()).pathname === path &&
          response.request().method() === method,
      );
    const pendingSendCreation = waitForSendMutation("/api/sends", "POST");
    await sendOwner
      .getByRole("button", { name: "Create encrypted Send", exact: true })
      .click();
    const createdSendResponse = await pendingSendCreation;
    assert.equal(createdSendResponse.status(), 200);
    const send = await createdSendResponse.json();
    assert.equal(send.expirationDate, new Date(expiresAt).toISOString());
    const openSendEditor = async (title: string) => {
      await sendOwner.getByText(title, { exact: true }).click();
      await sendOwner
        .getByRole("button", { name: "Edit settings", exact: true })
        .click();
    };
    const saveSend = async () => {
      const update = waitForSendMutation(`/api/sends/${send.id}`, "PUT");
      await sendOwner
        .getByRole("button", { name: "Save changes", exact: true })
        .click();
      const response = await update;
      assert.equal(response.status(), 200);
      return response.json();
    };
    await openSendEditor(sendTitle);
    assert.equal(await sendExpiration.inputValue(), hongKongDate(expiresAt));
    assert.equal(
      await sendDeletion.inputValue(),
      hongKongDate(Date.parse(send.deletionDate)),
    );
    const renamedTitle = "Renamed Send with the same dates";
    await sendName.fill(renamedTitle);
    const renamed = await saveSend();
    assert.equal(renamed.expirationDate, send.expirationDate);
    assert.equal(renamed.deletionDate, send.deletionDate);
    await openSendEditor(renamedTitle);
    const deleteAt = expiresAt + 86_400_000;
    await sendDeletion.fill(hongKongDate(deleteAt));
    await sendExpiration.fill("");
    const rescheduled = await saveSend();
    assert.equal(rescheduled.deletionDate, new Date(deleteAt).toISOString());
    assert.equal(rescheduled.expirationDate, null);
    console.log(
      "[web vault] Edited Send dates in Hong Kong time without shifting saved dates",
    );

    const recipient = await browser.newPage();
    await signIn(recipient, recipientEmail);
    await transfer(recipient);
    await recipient.locator('input[type="file"]').setInputFiles({
      name: "vault-export.json",
      mimeType: "application/json",
      buffer: exported,
    });
    await recipient
      .getByLabel("Encrypted export password", { exact: true })
      .fill(exportPassword);
    await recipient
      .getByRole("button", { name: "Import data", exact: true })
      .click();
    await recipient
      .getByText("Import complete. Folders: 0. Items: 1.", { exact: true })
      .waitFor();
    const sameNamedFolders = Array.from({ length: 2 }, () => ({
      id: crypto.randomUUID(),
      name: "Shared folder name",
    }));
    await recipient.locator('input[type="file"]').setInputFiles({
      name: "same-named-folders.json",
      mimeType: "application/json",
      buffer: Buffer.from(
        JSON.stringify({
          encrypted: false,
          folders: sameNamedFolders,
          items: sameNamedFolders.map(({ id }) => ({
            folderId: id,
            name: "Identical note",
            type: 2,
            secureNote: { type: 0 },
          })),
        }),
      ),
    });
    const [importSync] = await Promise.all([
      recipient.waitForResponse(
        (response: { url(): string }) =>
          new URL(response.url()).pathname === "/api/sync",
      ),
      recipient
        .getByRole("button", { name: "Import data", exact: true })
        .click(),
      recipient
        .getByText("Import complete. Folders: 2. Items: 2.", { exact: true })
        .waitFor(),
    ]);
    const syncedImport: {
      folders: { id: string }[];
      ciphers: { folderId: string | null }[];
    } = await importSync.json();
    assert.equal(syncedImport.folders.length, 2);
    assert.deepEqual(
      syncedImport.ciphers
        .flatMap(({ folderId }) => (folderId ? [folderId] : []))
        .sort(),
      syncedImport.folders.map(({ id }) => id).sort(),
    );
    console.log(
      "[web vault] Kept both folders and their item links when importing same-named folders",
    );
    await recipient
      .getByRole("link", { name: "My vault", exact: true })
      .click();
    await item(recipient, serverWinner).click();
    await recipient.getByText(/^\d{3} \d{3}$/).waitFor();
    console.log(
      "[web vault] Transferred the saved login and TOTP through password-protected JSON",
    );

    if (legacyShare) {
      const noteName = "Personal note with a legacy attachment";
      const legacy = await legacyShare(noteName);
      const sharingOwner = await browser.newPage();
      await signIn(sharingOwner);
      await item(sharingOwner, noteName).click();
      await sharingOwner
        .getByRole("button", {
          name: `Upgrade encryption for ${legacy.name}`,
          exact: true,
        })
        .waitFor();
      await sharingOwner.getByTitle("Edit", { exact: true }).click();
      async function chooseOrganization() {
        await sharingOwner
          .locator('[data-slot="field"]')
          .filter({ has: sharingOwner.getByText("Owner", { exact: true }) })
          .locator('[data-slot="select-trigger"]')
          .click();
        await sharingOwner
          .getByRole("option", { name: "Edgewarden CLI organization" })
          .click();
        await sharingOwner
          .locator('[data-slot="field"]')
          .filter({
            has: sharingOwner.getByText("Initial collection", { exact: true }),
          })
          .getByRole("checkbox")
          .click();
      }
      await chooseOrganization();
      const shared = sharingOwner.waitForResponse(
        (response: any) =>
          new URL(response.url()).pathname ===
            `/api/ciphers/${legacy.cipherId}` &&
          response.request().method() === "PUT",
      );
      await save(sharingOwner);
      const result = await shared;
      assert.equal(result.status(), 200, await result.text());
      const transferred = await result.json();
      assert.equal(transferred.organizationId, legacy.organizationId);
      assert.equal(transferred.attachments.length, 1);
      const [replacement] = transferred.attachments;
      assert.notEqual(replacement.id, legacy.attachmentId);
      assert(replacement.key);

      const loginName = "Shared recovery test";
      await nameInput(sharingOwner).waitFor({ state: "detached" });
      await sharingOwner
        .getByRole("button", { name: "New item", exact: true })
        .click();
      await nameInput(sharingOwner).fill(loginName);
      await chooseOrganization();
      await save(sharingOwner);
      await item(sharingOwner, loginName).click();
      await sharingOwner.getByTitle("Edit", { exact: true }).click();
      await sharingOwner
        .getByRole("button", { name: "Recovery code", exact: true })
        .click();
      const field = sharingOwner.getByPlaceholder("Field value").last();
      assert.equal(await field.getAttribute("type"), "password");
      const codes = "test-only-first\ntest-only-second";
      await field.evaluate((input: HTMLInputElement, text: string) => {
        const clipboardData = new DataTransfer();
        clipboardData.setData("text/plain", text);
        input.dispatchEvent(
          new ClipboardEvent("paste", {
            clipboardData,
            bubbles: true,
            cancelable: true,
          }),
        );
      }, codes);
      const edited = sharingOwner.waitForResponse(
        (response: any) =>
          new URL(response.url()).pathname.startsWith("/api/ciphers/") &&
          response.request().method() === "PUT",
      );
      await save(sharingOwner);
      const editResult = await edited;
      assert.equal(editResult.status(), 200, await editResult.text());
      assert.ok(!editResult.request().postData().includes("test-only-"));
      const savedLogin = await editResult.json();
      assert.equal(savedLogin.organizationId, legacy.organizationId);
      assert.deepEqual(savedLogin.collectionIds, transferred.collectionIds);
      assert.equal(savedLogin.fields[0].type, 1);
      const member = await browser.newPage();
      await signIn(member, legacy.memberEmail);
      await item(member, loginName).click();
      await member.getByText("Recovery code", { exact: true }).waitFor();
      assert.equal(await member.getByTitle("Edit", { exact: true }).count(), 0);
      assert.equal(
        await member.getByText("test-only-first", { exact: false }).count(),
        0,
      );
      await member.getByRole("button", { name: "Show field value" }).click();
      assert.equal(
        (
          await member
            .getByText("test-only-first", { exact: false })
            .innerText()
        ).trim(),
        codes,
      );
      console.log(
        "[web vault] Verified hidden multiline recovery codes on a shared login",
      );
      await item(member, noteName).click();
      const memberDownload = member.waitForEvent("download");
      await member
        .getByRole("button", { name: `Download ${legacy.name}`, exact: true })
        .click();
      const file = await memberDownload;
      assert.equal(file.suggestedFilename(), legacy.name);
      assert.deepEqual(await readFile(await file.path()), legacy.contents);
      console.log(
        "[web vault] Shared a legacy attachment and verified the organization member's downloaded bytes",
      );
    }

    const cookieRefresh = other.waitForResponse(
      (response: { url(): string; request(): { postData(): string | null } }) =>
        new URL(response.url()).pathname === "/identity/connect/token" &&
        new URLSearchParams(response.request().postData() ?? "").get(
          "grant_type",
        ) === "refresh_token",
    );
    // A full navigation discards the in-memory access token.
    await other.goto(`${server}/vault/unlock`);
    const refreshed = await cookieRefresh;
    assert.equal(refreshed.status(), 200);
    const session = await refreshed.json();
    assert.equal(typeof session.access_token, "string");
    assert.equal(Object.hasOwn(session, "refresh_token"), false);
    await other.getByLabel("Master password", { exact: true }).waitFor();
    console.log(
      "[web vault] Restored a session after navigation with the HttpOnly refresh cookie",
    );

    await other
      .getByRole("button", { name: "Unlock with another device" })
      .click();
    const verificationPhrase = await other
      .getByRole("status")
      .locator("code")
      .innerText();
    await primary.getByRole("button", { name: "Review requests" }).click();
    const requests = primary.locator("#device-login-requests");
    await requests.getByText("Vault unlock request", { exact: true }).waitFor();
    await requests.getByText(verificationPhrase, { exact: true }).waitFor();
    await requests
      .getByRole("button", { name: "Approve", exact: true })
      .click();
    await other.waitForURL(`${server}/vault`);
    await item(other, serverWinner).waitFor();
    console.log(
      "[web vault] Approved a locked browser from a second device and decrypted its existing vault",
    );

    async function accountAction(page: typeof primary, name: string) {
      await page.getByRole("button", { name: "Switch account" }).click();
      await page.getByRole("menuitem", { name, exact: true }).click();
    }
    await accountAction(other, "Add account");
    await other.waitForURL(`${server}/login?add=1`);
    await signIn(other, recipientEmail);
    const secondTab = await other.context().newPage();
    await secondTab.goto(`${server}/vault/unlock`);
    await secondTab.getByText(recipientEmail, { exact: true }).waitFor();
    await accountAction(other, email);
    await other.getByText(email, { exact: true }).waitFor();
    await other.getByLabel("Master password", { exact: true }).fill(password);
    await other
      .getByRole("button", { name: "Unlock vault", exact: true })
      .click();
    await item(other, serverWinner).waitFor();
    await secondTab.reload();
    await secondTab.getByText(recipientEmail, { exact: true }).waitFor();
    await secondTab
      .getByLabel("Master password", { exact: true })
      .fill(password);
    await secondTab
      .getByRole("button", { name: "Unlock vault", exact: true })
      .click();
    await secondTab.waitForURL(`${server}/vault`);
    await accountAction(other, "Lock vault");
    await other.waitForURL(`${server}/vault/unlock`);
    await secondTab
      .getByRole("button", { name: "New item", exact: true })
      .waitFor();
    await accountAction(secondTab, "Sign out of this account");
    await secondTab.waitForURL(`${server}/login`);
    await other.reload();
    await other.getByText(email, { exact: true }).waitFor();
    await signIn(secondTab, recipientEmail);
    secondTab.once("dialog", (dialog: { accept(): Promise<void> }) =>
      dialog.accept(),
    );
    await accountAction(secondTab, "Sign out of all accounts");
    await secondTab.waitForURL(`${server}/login`);
    await other.waitForURL(`${server}/login?reason=remote`);
    assert.equal(
      (await other.context().cookies()).some(({ name }: { name: string }) =>
        name.includes("edgewarden_refresh"),
      ),
      false,
    );
    console.log(
      "[web vault] Switched accounts and verified isolated tabs, single and all-account sign out",
    );
  } finally {
    await browser.close();
  }
}
