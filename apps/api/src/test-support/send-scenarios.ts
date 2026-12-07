import assert from "node:assert/strict";
import { test, vi } from "vitest";
import { createDatabase } from "../middleware/db";
import { D1Dialect } from "../services/db/d1-dialect";
import { runMaintenance } from "../services/maintenance";
import type { WorkerBindings } from "../worker-bindings";
import { expectJson } from "./api-harness";
import { createBackupRestoreFixture } from "./backup-restore-fixture";

export interface SendScenarioContext {
  readonly bindings: WorkerBindings;
  readonly database: D1Database;
  readonly accessToken: string;
  readonly memberAccessToken: string;
  readonly cipherId: string;
  readonly email: string;
  sendId: string;
  sendAccessId: string;
  request: (path: string, init?: RequestInit) => Promise<Response>;
  masterPasswordHash: string;
}

export function registerSendScenarios(context: SendScenarioContext): void {
  const request = context.request;
  const MASTER_PASSWORD_HASH = context.masterPasswordHash;
  const issueSendAccessToken = async (
    sendId: string,
    passwordHash?: string,
  ): Promise<string> => {
    const response = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "send_access",
        client_id: "send",
        scope: "api.send.access",
        send_id: sendId,
        ...(passwordHash ? { password_hash_b64: passwordHash } : {}),
      }),
    });
    assert.equal(response.status, 200, await response.clone().text());
    return (await response.json<{ access_token: string }>()).access_token;
  };
  const accessSend = (token: string) =>
    request("/api/sends/access", {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
    });

  test("advances the owner's sync revision when a Send reaches its deletion date", async () => {
    const account = await createBackupRestoreFixture({
      database: context.database,
      request,
      masterPasswordHash: MASTER_PASSWORD_HASH,
    });
    const deadline = Math.floor(Date.now() / 1000) + 120;
    const clock = vi
      .spyOn(Date, "now")
      .mockReturnValue((deadline - 90) * 1000);
    const headers = {
      authorization: `Bearer ${account.accessToken}`,
      "content-type": "application/json",
    };
    const get = (path: string) => request(path, { headers });
    const revision = () =>
      get("/api/accounts/revision-date").then(expectJson<number>);
    const sync = () =>
      get("/api/sync").then(expectJson<{ sends: { id: string }[] }>);
    const { db } = await createDatabase(context.database);
    try {
      const send = await expectJson<{ id: string }>(
        await request("/api/sends", {
          method: "POST",
          headers,
          body: JSON.stringify({
            type: 0,
            name: "send-expiring-on-next-sync",
            key: "encrypted-send-key",
            text: { text: "encrypted-send-text" },
            deletionDate: new Date(deadline * 1000).toISOString(),
          }),
        }),
      );
      assert.ok((await sync()).sends.some(({ id }) => id === send.id));
      const before = await revision();
      clock.mockReturnValue(deadline * 1000);
      await runMaintenance(db, context.bindings, deadline);
      const after = await revision();
      assert.ok(after > before);
      assert.equal((await sync()).sends.some(({ id }) => id === send.id), false);
      await runMaintenance(db, context.bindings, deadline);
      assert.equal(await revision(), after);
    } finally {
      clock.mockRestore();
      await db.deleteFrom("users").where("id", "=", account.userId).execute();
      await db.destroy();
    }
  });

  test("validates Send dates and clears omitted expiration on a full edit", async () => {
    const headers = {
      authorization: `Bearer ${context.accessToken}`,
      "content-type": "application/json",
    };
    const timestamp = Math.floor(Date.now() / 1000) * 1000;
    const daysFromNow = (days: number) =>
      new Date(timestamp + days * 86_400_000).toISOString();
    const expirationDate = daysFromNow(2);
    const textSend = {
      type: 0,
      name: "send-dates",
      key: "encrypted-key",
      text: { text: "encrypted-text" },
      deletionDate: daysFromNow(30.5),
    };
    const post = (path: string, body: object) =>
      request(path, { method: "POST", headers, body: JSON.stringify(body) });
    assert.equal(
      (await post("/api/sends", { ...textSend, deletionDate: daysFromNow(32) }))
        .status,
      400,
    );
    assert.equal(
      (
        await post("/api/sends", {
          ...textSend,
          expirationDate: daysFromNow(-1),
        })
      ).status,
      400,
    );
    assert.equal(
      (
        await post("/api/sends/file/v2", {
          ...textSend,
          type: 1,
          fileLength: 64,
          file: { fileName: "encrypted-file-name" },
          expirationDate: daysFromNow(31),
        })
      ).status,
      400,
    );
    const created = await post("/api/sends", { ...textSend, expirationDate });
    assert.equal(created.status, 200, await created.clone().text());
    const { id } = await created.json<{ id: string }>();
    const edit = (body: object) =>
      request(`/api/sends/${id}`, {
        method: "PUT",
        headers,
        body: JSON.stringify(body),
      });
    const patched = await edit({ name: "renamed-send" });
    assert.equal(patched.status, 200);
    assert.equal(
      (await patched.json<{ expirationDate: string }>()).expirationDate,
      expirationDate,
    );
    assert.equal((await edit({ deletionDate: daysFromNow(1) })).status, 400);
    assert.equal((await edit({ expirationDate: daysFromNow(31) })).status, 400);
    const replaced = await edit({ ...textSend, deletionDate: daysFromNow(1) });
    assert.equal(replaced.status, 200, await replaced.clone().text());
    assert.equal(
      (await replaced.json<{ expirationDate: null }>()).expirationDate,
      null,
    );
    assert.equal(
      (await request(`/api/sends/${id}`, { method: "DELETE", headers })).status,
      200,
    );
  });

  test("verifies Send recipient codes once and binds access to the recipient policy", async () => {
    const bindings = context.bindings;
    const { EMAIL, EMAIL_FROM, EMAIL_PROVIDER } = bindings;
    const delivered: EmailMessageBuilder[] = [];
    bindings.EMAIL = {
      async send(message) {
        if ("to" in message && "subject" in message) delivered.push(message);
        return { messageId: "test-send-code" };
      },
    };
    bindings.EMAIL_FROM = "vault@example.com";
    bindings.EMAIL_PROVIDER = "cloudflare";

    try {
      const headers = {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      };
      const created = await request("/api/sends", {
        method: "POST",
        headers,
        body: JSON.stringify({
          type: 0,
          name: "recipient-test-send",
          key: "encrypted-key",
          text: { text: "encrypted-text" },
          deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
        }),
      });
      assert.equal(created.status, 200);
      const send = await created.json<{ id: string; accessId: string }>();
      const update = (email: string, name?: string) =>
        request(`/api/sends/${send.id}`, {
          method: "PUT",
          headers,
          body: JSON.stringify({ authType: 0, emails: email, name }),
        });
      const beforeRestriction = await issueSendAccessToken(send.accessId);
      assert.equal((await update("Reader@Example.com")).status, 200);
      assert.equal((await accessSend(beforeRestriction)).status, 404);

      const exchange = (args: Record<string, string> = {}) =>
        request("/identity/connect/token", {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            grant_type: "send_access",
            client_id: "send",
            send_id: send.accessId,
            ...args,
          }),
        });
      const expectChallenge = async (response: Response, type: string) => {
        assert.equal(response.status, 400);
        assert.equal(
          (await response.json<{ send_access_error_type: string }>())
            .send_access_error_type,
          type,
        );
      };
      await expectChallenge(await exchange(), "email_required");
      await expectChallenge(
        await exchange({ email: "other@example.com" }),
        "email_and_otp_required",
      );
      assert.equal(delivered.length, 0);
      const email = "READER@EXAMPLE.COM";
      const requests = await Promise.all([
        exchange({ email }),
        exchange({ email }),
      ]);
      for (const response of requests)
        await expectChallenge(response, "email_and_otp_required");
      assert.equal(delivered.length, 1);
      assert.equal(delivered[0]?.to, "reader@example.com");
      const otp = delivered[0]?.text?.match(/\b\d{6}\b/)?.[0];
      assert.ok(otp);

      await expectChallenge(
        await exchange({ email: "other@example.com", otp }),
        "email_and_otp_required",
      );
      const wrongCode = otp === "000000" ? "000001" : "000000";
      await expectChallenge(
        await exchange({ email, otp: wrongCode }),
        "email_and_otp_required",
      );
      const results = await Promise.all([
        exchange({ email, otp }),
        exchange({ email, otp }),
      ]);
      assert.deepEqual(results.map(({ status }) => status).sort(), [200, 400]);
      const accepted = results.find((response) => response.ok);
      assert.ok(accepted);
      const { access_token } = await accepted.json<{ access_token: string }>();
      const claims = JSON.parse(
        Buffer.from(access_token.split(".")[1], "base64url").toString(),
      );
      assert.equal(claims.send_id, send.id);
      assert.equal(claims.send_email, email.toLowerCase());
      assert.equal(claims.type, "Send");
      assert.equal((await accessSend(access_token)).status, 200);
      assert.equal((await update("other@example.com")).status, 200);
      assert.equal((await accessSend(access_token)).status, 404);
      assert.equal((await update(email)).status, 200);
      assert.equal((await accessSend(access_token)).status, 404);

      // Returning to the same recipient invalidates a code even if the
      // recipient never submitted it, and allows an immediate fresh request.
      await expectChallenge(await exchange({ email }), "email_and_otp_required");
      const unusedCode = delivered[1]?.text?.match(/\b\d{6}\b/)?.[0];
      assert.ok(unusedCode);
      assert.equal((await update("other@example.com")).status, 200);
      assert.equal((await update(email)).status, 200);
      await expectChallenge(
        await exchange({ email, otp: unusedCode }),
        "email_and_otp_required",
      );
      await expectChallenge(await exchange({ email }), "email_and_otp_required");
      const freshCode = delivered[2]?.text?.match(/\b\d{6}\b/)?.[0];
      assert.ok(freshCode);
      const reopened = await expectJson<{ access_token: string }>(
        await exchange({ email, otp: freshCode }),
      );
      assert.equal((await accessSend(reopened.access_token)).status, 200);
      assert.equal((await update(email, "updated-encrypted-name")).status, 200);
      assert.equal((await accessSend(reopened.access_token)).status, 200);
    } finally {
      Object.assign(bindings, { EMAIL, EMAIL_FROM, EMAIL_PROVIDER });
    }
  });

  test("validates and creates a text Send with an atomic revision update", async () => {
    const auth = { authorization: `Bearer ${context.accessToken}` };
    const invalid = await request("/api/sends", {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ type: 0, name: "missing-required-fields" }),
    });
    assert.equal(invalid.status, 400);

    const created = await request("/api/sends", {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({
        type: 0,
        name: "encrypted-send-name",
        key: "encrypted-send-key",
        text: { text: "encrypted-send-text", hidden: false },
        // Swift JSONEncoder represents Date as seconds since 2001-01-01.
        deletionDate: (Date.now() + 86_400_000) / 1_000 - 978_307_200,
      }),
    });
    assert.equal(created.status, 200, await created.clone().text());
    const send = await created.json<{ id: string; accessId: string }>();
    context.sendId = send.id;
    context.sendAccessId = send.accessId;

    const emailSendResponse = await request("/api/sends", {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({
        type: 0,
        name: "encrypted-email-send-name",
        key: "encrypted-email-send-key",
        text: { text: "encrypted-email-send-text", hidden: false },
        emails: "first@example.com, second@example.com",
        deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
      }),
    });
    assert.equal(
      emailSendResponse.status,
      200,
      await emailSendResponse.clone().text(),
    );
    const emailSend = await emailSendResponse.json<{
      id: string;
      emails: string;
    }>();
    assert.equal(emailSend.emails, "first@example.com,second@example.com");
    await context.database
      .prepare("DELETE FROM sends WHERE id = ?")
      .bind(emailSend.id)
      .run();
  });

  test("serves public Sends while private Send middleware hides unknown ids", async () => {
    const missing = await request(`/api/sends/${crypto.randomUUID()}`, {
      headers: { authorization: `Bearer ${context.accessToken}` },
    });
    assert.equal(missing.status, 404);

    const accessed = await accessSend(
      await issueSendAccessToken(context.sendAccessId),
    );
    assert.equal(accessed.status, 200, await accessed.clone().text());
    const body = await accessed.json<{
      id: string;
      text: { text: string };
    }>();
    assert.equal(body.id, context.sendId);
    assert.equal(body.text.text, "encrypted-send-text");
  });

  test("preserves Send passwords on metadata edits and accepts explicit replacements", async () => {
    const clientPasswordHash = "client-derived-send-password-hash";
    const created = await request("/api/sends", {
      method: "POST",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        type: 0,
        name: "password-send",
        key: "encrypted-send-key",
        text: { text: "password-protected-text", hidden: false },
        password: clientPasswordHash,
        authType: 1,
        deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
      }),
    });
    assert.equal(created.status, 200, await created.clone().text());
    const send = await created.json<{
      id: string;
      accessId: string;
      password: string;
    }>();
    assert.ok(send.password);
    const edit = (body: Record<string, unknown>) =>
      request(`/api/sends/${send.id}`, {
        method: "PUT",
        headers: {
          authorization: `Bearer ${context.accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify(body),
      });
    const tokenRequest = (passwordHash?: string) =>
      request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "send_access",
          client_id: "send",
          scope: "api.send.access",
          send_id: send.accessId,
          ...(passwordHash ? { password_hash_b64: passwordHash } : {}),
        }),
      });
    const required = await tokenRequest();
    assert.equal(required.status, 400);
    assert.equal(
      (await required.json<{ send_access_error_type: string }>())
        .send_access_error_type,
      "password_hash_b64_required",
    );
    assert.equal((await tokenRequest("wrong")).status, 400);

    const readCredential = () =>
      context.database
        .prepare("SELECT password_hash, password_salt FROM sends WHERE id = ?")
        .bind(send.id)
        .first();
    const originalCredential = await readCredential();
    for (const authFields of [
      { authType: 1 },
      { authType: 1, password: null },
      { authType: 1, password: send.password },
      { password: send.password },
    ]) {
      const edited = await edit({
        name: "edited-password-send",
        ...authFields,
      });
      assert.equal(edited.status, 200, await edited.clone().text());
      assert.equal(
        (await edited.json<{ name: string }>()).name,
        "edited-password-send",
      );
      assert.deepEqual(await readCredential(), originalCredential);
    }

    const granted = await tokenRequest(clientPasswordHash);
    assert.equal(granted.status, 200, await granted.clone().text());
    const accessToken = (
      await granted.json<{ access_token: string; scope: string }>()
    ).access_token;
    const accessed = await request("/api/sends/access", {
      method: "POST",
      headers: { authorization: `Bearer ${accessToken}` },
    });
    assert.equal(accessed.status, 200, await accessed.clone().text());
    assert.equal(
      (await accessed.json<{ text: { text: string } }>()).text.text,
      "password-protected-text",
    );
    const replacement = "replacement-client-derived-send-password-hash";
    assert.equal(
      (await edit({ authType: 1, password: replacement })).status,
      200,
    );
    assert.equal((await tokenRequest(clientPasswordHash)).status, 400);
    assert.equal((await tokenRequest(replacement)).status, 200);
    await context.database
      .prepare("DELETE FROM sends WHERE id = ?")
      .bind(send.id)
      .run();
  });

  test("counts concurrent Send access once and notifies only the owner", async () => {
    const created = await request("/api/sends", {
      method: "POST",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        type: 0,
        name: "limited-encrypted-send",
        key: "encrypted-send-key",
        text: { text: "limited-encrypted-text", hidden: false },
        maxAccessCount: 1,
        deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
      }),
    });
    assert.equal(created.status, 200, await created.clone().text());
    const send = await created.json<{ id: string; accessId: string }>();
    const accessToken = await issueSendAccessToken(send.accessId);
    const owner = await context.database
      .prepare("SELECT user_id FROM sends WHERE id = ?")
      .bind(send.id)
      .first<string>("user_id");
    const readRevision = () =>
      context.database
        .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
        .bind(owner)
        .first<number>("revision_date");
    const before = await readRevision();
    assert.ok(before);
    const previousRealtime = context.bindings.REALTIME;
    const broadcasts: unknown[] = [];
    context.bindings.REALTIME = {
      getByName: (userId: string) => ({
        fetch: async (_input: string, init?: RequestInit) => {
          broadcasts.push({ userId, message: JSON.parse(String(init?.body)) });
          return new Response(null, { status: 204 });
        },
      }),
    } as unknown as CloudflareBindings["REALTIME"];
    const access = () => accessSend(accessToken);
    const responses = await Promise.all([access(), access()]).finally(() => {
      context.bindings.REALTIME = previousRealtime;
    });
    assert.deepEqual(
      responses.map((response) => response.status).sort(),
      [200, 404],
    );
    const row = await context.database
      .prepare("SELECT access_count, updated_at FROM sends WHERE id = ?")
      .bind(send.id)
      .first<{ access_count: number; updated_at: number }>();
    assert.equal(row?.access_count, 1);
    const after = await readRevision();
    assert.ok(after && after > before);
    assert.deepEqual(broadcasts, [
      {
        userId: owner,
        message: {
          type: "vault-resource",
          resource: "send",
          action: "upsert",
          operation: "update",
          id: send.id,
          resourceRevisionDate: new Date(row.updated_at * 1000).toISOString(),
          accountRevision: (after + 1) * 1000,
          revisionDate: after,
          userId: owner,
        },
      },
    ]);
  });

  test("changes and clears a Send access limit without resetting the count", async () => {
    const headers = {
      authorization: `Bearer ${context.accessToken}`,
      "content-type": "application/json",
    };
    const { id, accessId } = await expectJson<{ id: string; accessId: string }>(
      await request("/api/sends", {
        method: "POST",
        headers,
        body: JSON.stringify({
          type: 0,
          name: "editable-limit",
          key: "encrypted-key",
          text: { text: "encrypted-text" },
          deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
        }),
      }),
    );
    const update = async (payload: Record<string, unknown>) => {
      const { maxAccessCount, accessCount } = await expectJson<{
        maxAccessCount: number | null;
        accessCount: number;
      }>(
        await request(`/api/sends/${id}`, {
          method: "PUT",
          headers,
          body: JSON.stringify(payload),
        }),
      );
      return { maxAccessCount, accessCount };
    };
    try {
      const token = await issueSendAccessToken(accessId);
      assert.equal((await accessSend(token)).status, 200);
      assert.equal((await accessSend(token)).status, 200);
      assert.deepEqual(await update({ MaxAccessCount: 1 }), {
        maxAccessCount: 1,
        accessCount: 2,
      });
      assert.equal((await accessSend(token)).status, 404);
      assert.deepEqual(await update({ name: "edited-name" }), {
        maxAccessCount: 1,
        accessCount: 2,
      });
      assert.deepEqual(await update({ maxAccessCount: 3 }), {
        maxAccessCount: 3,
        accessCount: 2,
      });
      assert.equal((await accessSend(token)).status, 200);
      assert.equal((await accessSend(token)).status, 404);
      assert.deepEqual(await update({ maxAccessCount: null }), {
        maxAccessCount: null,
        accessCount: 3,
      });
      assert.equal((await accessSend(token)).status, 200);
      assert.deepEqual(await update({ maxAccessCount: 4 }), {
        maxAccessCount: 4,
        accessCount: 4,
      });
      assert.deepEqual(
        await update({
          type: 0,
          key: "encrypted-key",
          deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
        }),
        { maxAccessCount: null, accessCount: 4 },
      );
      assert.equal((await accessSend(token)).status, 200);
    } finally {
      await context.database
        .prepare("DELETE FROM sends WHERE id = ?")
        .bind(id)
        .run();
    }
  });

  test("publishes a file Send once and keeps its download available", async () => {
    const auth = {
      authorization: `Bearer ${context.accessToken}`,
      "content-type": "application/json",
    };
    const firstBytes = new Uint8Array([1, 2, 3, 4]);
    const secondBytes = new Uint8Array([5, 6, 7, 8]);
    const created = await request("/api/sends/file/v2", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        type: 1,
        name: "encrypted-file-send-name",
        key: "encrypted-file-send-key",
        fileLength: firstBytes.byteLength,
        file: { fileName: "encrypted-file-name" },
        deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
      }),
    });
    assert.equal(created.status, 200, await created.clone().text());
    const metadata = await created.json<{
      url: string;
      fileUploadType: number;
      sendResponse: {
        id: string;
        accessId: string;
        file: { id: string; size: string };
      };
    }>();
    assert.equal(metadata.fileUploadType, 0);
    assert.equal(metadata.sendResponse.file.size, String(firstBytes.byteLength));
    const uploadUrl = new URL(metadata.url);
    assert.equal(uploadUrl.search, "");
    const upload = (bytes: Uint8Array) => {
      const form = new FormData();
      form.set("data", new File([bytes], "encrypted-file-name"));
      return request(uploadUrl.pathname, {
        method: "POST",
        headers: { authorization: auth.authorization },
        body: form,
      });
    };
    const unauthenticatedUpload = new FormData();
    unauthenticatedUpload.set(
      "data",
      new File([firstBytes], "encrypted-file-name"),
    );
    assert.equal(
      (
        await request(uploadUrl.pathname, {
          method: "POST",
          body: unauthenticatedUpload,
        })
      ).status,
      401,
    );
    const legacyUpload = await request(uploadUrl.pathname, {
      method: "PUT",
      headers: {
        authorization: auth.authorization,
        "content-type": "application/octet-stream",
      },
      body: firstBytes,
    });
    assert.equal(legacyUpload.status, 404);
    const directUpload = await upload(firstBytes);
    assert.equal(directUpload.status, 201, await directUpload.clone().text());
    assert.equal((await request(uploadUrl.pathname, { headers: auth })).status, 404);

    const sendAccessToken = await issueSendAccessToken(
      metadata.sendResponse.accessId,
    );
    const accessed = await accessSend(sendAccessToken);
    assert.equal(accessed.status, 200);
    assert.equal(
      (await accessed.json<{ file: { size: string } }>()).file.size,
      String(firstBytes.byteLength),
    );
    const issueDownload = async (token = sendAccessToken) => {
      const response = await request(
        `/api/sends/access/file/${metadata.sendResponse.file.id}`,
        {
          method: "POST",
          headers: { authorization: `Bearer ${token}` },
        },
      );
      assert.equal(response.status, 200, await response.clone().text());
      return new URL((await response.json<{ url: string }>()).url);
    };
    const firstDownloadUrl = await issueDownload();
    const download = (url: URL) => request(`${url.pathname}${url.search}`);
    const firstDownload = await download(firstDownloadUrl);
    assert.equal(firstDownload.status, 200);
    assert.deepEqual(
      new Uint8Array(await firstDownload.arrayBuffer()),
      firstBytes,
    );

    assert.equal((await upload(secondBytes)).status, 400);
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const retried = await download(firstDownloadUrl);
      assert.equal(retried.status, 200);
      assert.deepEqual(
        new Uint8Array(await retried.arrayBuffer()),
        firstBytes,
      );
    }
    const owned = await request(`/api/sends/${metadata.sendResponse.id}`, {
      headers: auth,
    });
    assert.equal(owned.status, 200);
    assert.equal((await owned.json<{ accessCount: number }>()).accessCount, 1);

    const setDisabled = (disabled: boolean) =>
      request(`/api/sends/${metadata.sendResponse.id}`, {
        method: "PUT",
        headers: { ...auth, "content-type": "application/json" },
        body: JSON.stringify({ disabled }),
      });
    assert.equal((await setDisabled(true)).status, 200);
    assert.equal((await download(firstDownloadUrl)).status, 404);
    assert.equal((await setDisabled(false)).status, 200);
    assert.equal((await accessSend(sendAccessToken)).status, 404);
    assert.equal((await download(firstDownloadUrl)).status, 404);
    const reopenedToken = await issueSendAccessToken(
      metadata.sendResponse.accessId,
    );
    const reopenedUrl = await issueDownload(reopenedToken);
    assert.equal((await download(reopenedUrl)).status, 200);

    const limited = await expectJson<{
      accessCount: number;
      maxAccessCount: number;
    }>(
      await request(`/api/sends/${metadata.sendResponse.id}`, {
        method: "PUT",
        headers: { ...auth, "content-type": "application/json" },
        body: JSON.stringify({ maxAccessCount: 0 }),
      }),
    );
    assert.equal(limited.maxAccessCount, 0);
    assert.equal(limited.accessCount, 2);
    assert.equal(
      (
        await request(
          `/api/sends/access/file/${metadata.sendResponse.file.id}`,
          {
            method: "POST",
            headers: { authorization: `Bearer ${reopenedToken}` },
          },
        )
      ).status,
      404,
    );
    assert.equal((await download(reopenedUrl)).status, 200);

    const restricted = await request(`/api/sends/${metadata.sendResponse.id}`, {
      method: "PUT",
      headers: auth,
      body: JSON.stringify({ authType: 1, password: "new-download-password" }),
    });
    assert.equal(restricted.status, 200, await restricted.clone().text());
    assert.equal((await download(reopenedUrl)).status, 404);
    await context.database
      .prepare("DELETE FROM sends WHERE id = ?")
      .bind(metadata.sendResponse.id)
      .run();
  });

  test.each([0, 1] as const)(
    "rejects Send type %s if its creating device is deactivated before commit",
    async (type) => {
      const authorization = `Bearer ${context.accessToken}`;
      const identifier = crypto.randomUUID();
      const { access_token } = await expectJson<{ access_token: string }>(
        await request("/identity/connect/token", {
          method: "POST",
          body: new URLSearchParams({
            grant_type: "password",
            username: context.email,
            password: MASTER_PASSWORD_HASH,
            deviceIdentifier: identifier,
            deviceName: "Create Send fixture",
            deviceType: "14",
          }),
        }),
      );
      const { id: deviceId } = await expectJson<{ id: string }>(
        await request(`/api/devices/identifier/${identifier}`, {
          headers: { authorization },
        }),
      );
      const name = `create-send-fixture-${crypto.randomUUID()}`;
      const snapshot = () =>
        context.database
          .prepare(`SELECT
            (SELECT COUNT(*) FROM sends WHERE name = ?) AS sends,
            (SELECT revision_date FROM user_revisions
              WHERE user_id = (SELECT id FROM users WHERE email = ?)) AS revision`)
          .bind(name, context.email)
          .first();
      const before = await snapshot();
      const executeBatch = D1Dialect.prototype.batch;
      let deactivated = false;
      const spy = vi
        .spyOn(D1Dialect.prototype, "batch")
        .mockImplementation(async function (this: D1Dialect, queries) {
          const createsSend = queries.some((query) =>
            ("sql" in query ? query : query.compile()).sql.startsWith(
              'insert into "sends"',
            ),
          );
          if (!deactivated && createsSend) {
            deactivated = true;
            const response = await request(
              `/api/devices/${deviceId}/deactivate`,
              {
                method: "POST",
                headers: { authorization },
              },
            );
            assert.equal(response.status, 200);
          }
          return executeBatch.call(this, queries);
        });
      try {
        const response = await request(
          type ? "/api/sends/file/v2" : "/api/sends",
          {
            method: "POST",
            headers: {
              authorization: `Bearer ${access_token}`,
              "content-type": "application/json",
            },
            body: JSON.stringify({
              type,
              name,
              key: "encrypted-send-key",
              deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
              ...(type
                ? {
                    fileLength: 4,
                    file: { fileName: "encrypted-file-name" },
                  }
                : { text: { text: "encrypted-send-text", hidden: false } }),
            }),
          },
        );
        assert.ok(deactivated);
        assert.equal(response.status, 401, await response.text());
        assert.deepEqual(await snapshot(), before);
      } finally {
        spy.mockRestore();
      }
    },
  );

  test("keeps a file Send pending if the uploading device is revoked before publication", async () => {
    const owner = {
      authorization: `Bearer ${context.accessToken}`,
      "content-type": "application/json",
    };
    const identifier = crypto.randomUUID();
    const { access_token } = await expectJson<{ access_token: string }>(
      await request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "password",
          username: context.email,
          password: MASTER_PASSWORD_HASH,
          deviceIdentifier: identifier,
          deviceName: "File Send upload device",
          deviceType: "14",
        }),
      }),
    );
    const { id: deviceId } = await expectJson<{ id: string }>(
      await request(`/api/devices/identifier/${identifier}`, {
        headers: owner,
      }),
    );
    const bytes = new Uint8Array([1, 2, 3, 4]);
    const { url, sendResponse } = await expectJson<{
      url: string;
      sendResponse: { id: string };
    }>(
      await request("/api/sends/file/v2", {
        method: "POST",
        headers: owner,
        body: JSON.stringify({
          type: 1,
          name: "revoked-file-send",
          key: "encrypted-send-key",
          fileLength: bytes.byteLength,
          file: { fileName: "encrypted-file-name" },
          deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
        }),
      }),
    );
    const uploadPath = new URL(url).pathname;
    const upload = (authorization: string) => {
      const body = new FormData();
      body.set("data", new File([bytes], "encrypted-file-name"));
      return request(uploadPath, {
        method: "POST",
        headers: { authorization },
        body,
      });
    };
    const getSend = () =>
      context.database
        .prepare("SELECT storage_key, data FROM sends WHERE id = ?")
        .bind(sendResponse.id)
        .first();
    const before = await getSend();
    assert.ok(before);

    const executeBatch = D1Dialect.prototype.batch;
    let revoked = false;
    const spy = vi
      .spyOn(D1Dialect.prototype, "batch")
      .mockImplementation(async function (this: D1Dialect, queries) {
        const first = queries[0];
        const statement = first && ("sql" in first ? first : first.compile());
        if (
          !revoked &&
          statement?.sql.trimStart().startsWith("UPDATE sends SET storage_key")
        ) {
          revoked = true;
          const response = await request(
            `/api/devices/${deviceId}/deactivate`,
            { method: "POST", headers: owner },
          );
          assert.equal(response.status, 200);
        }
        return executeBatch.call(this, queries);
      });
    try {
      const response = await upload(`Bearer ${access_token}`);
      assert.ok(revoked);
      assert.equal(response.status, 401, await response.clone().text());
    } finally {
      spy.mockRestore();
    }
    assert.deepEqual(await getSend(), before);
    assert.equal((await upload(`Bearer ${access_token}`)).status, 401);
    const retried = await upload(owner.authorization);
    assert.equal(retried.status, 201, await retried.clone().text());
    assert.equal((await request(uploadPath, { headers: owner })).status, 404);
    assert.equal(
      (
        await request(`/api/sends/${sendResponse.id}`, {
          method: "DELETE",
          headers: owner,
        })
      ).status,
      200,
    );
  });

  test("updates text Send data without replacing it with an incompatible shape", async () => {
    const missingPassword = await request(`/api/sends/${context.sendId}`, {
      method: "PUT",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ authType: 1 }),
    });
    assert.equal(missingPassword.status, 400);

    const updated = await request(`/api/sends/${context.sendId}`, {
      method: "PUT",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        text: { text: "updated-encrypted-text", hidden: false },
      }),
    });
    assert.equal(updated.status, 200, await updated.clone().text());
    assert.equal(
      (await updated.json<{ text: { text: string } }>()).text.text,
      "updated-encrypted-text",
    );

    const accessed = await accessSend(
      await issueSendAccessToken(context.sendAccessId),
    );
    assert.equal(accessed.status, 200);
    assert.equal(
      (await accessed.json<{ text: { text: string } }>()).text.text,
      "updated-encrypted-text",
    );
  });

  test.each(["remove-password", "remove-auth"])(
    "%s removes every Send authentication mechanism",
    async (endpoint) => {
      const auth = {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      };
      const created = await request("/api/sends", {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          type: 0,
          name: `authenticated-send-${endpoint}`,
          key: "encrypted-key",
          text: { text: "encrypted-text", hidden: false },
          password: "send-password",
          emails: ["reader@example.com"],
          authType: 1,
          deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
        }),
      });
      assert.equal(created.status, 200, await created.clone().text());
      const createdBody = await created.json<{
        id: string;
        emails: string | null;
      }>();
      assert.equal(createdBody.emails, "reader@example.com");
      const sendId = createdBody.id;
      const removed = await request(`/api/sends/${sendId}/${endpoint}`, {
        method: "PUT",
        headers: auth,
      });
      assert.equal(removed.status, 200, await removed.clone().text());
      assert.deepEqual(
        await removed
          .json<{
            password: string | null;
            emails: string[] | null;
            authType: number;
          }>()
          .then((body) => [body.password, body.emails, body.authType]),
        [null, null, 2],
      );
      assert.deepEqual(
        await context.database
          .prepare(
            "SELECT password_hash, password_salt, password_iterations, password_algorithm, emails, auth_type FROM sends WHERE id = ?",
          )
          .bind(sendId)
          .first(),
        {
          password_hash: null,
          password_salt: null,
          password_iterations: null,
          password_algorithm: null,
          emails: null,
          auth_type: 2,
        },
      );
    },
  );

  test("validates passkey requests before WebAuthn processing", async () => {
    const auth = { authorization: `Bearer ${context.accessToken}` };
    const invalidOptions = await request("/api/webauthn/attestation-options", {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(invalidOptions.status, 400);

    const unknownCredential = await request(
      `/api/webauthn/${crypto.randomUUID()}/delete`,
      {
        method: "POST",
        headers: { ...auth, "content-type": "application/json" },
        body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
      },
    );
    assert.equal(unknownCredential.status, 404);
  });

  test("includes independently stored cipher fields and Sends in sync", async () => {
    const response = await request("/api/sync", {
      headers: { authorization: `Bearer ${context.accessToken}` },
    });
    assert.equal(response.status, 200);
    const sync = await response.json<{
      ciphers: Array<{ id: string; fields: unknown[] | null }>;
      sends: Array<{ id: string }>;
    }>();
    assert.equal(
      sync.ciphers.find((cipher) => cipher.id === context.cipherId)?.fields
        ?.length,
      1,
    );
    assert.ok(sync.sends.some((send) => send.id === context.sendId));
  });

  test.each([
    "edit",
    "disable",
    "remove-auth",
    "remove-password",
    "delete",
    "bulk-delete",
  ] as const)(
    "rolls back Send %s when the device session ends before the batch",
    async (operation) => {
      const owner = {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      };
      const identifier = crypto.randomUUID();
      const { access_token } = await expectJson<{ access_token: string }>(
        await request("/identity/connect/token", {
          method: "POST",
          body: new URLSearchParams({
            grant_type: "password",
            username: context.email,
            password: MASTER_PASSWORD_HASH,
            deviceIdentifier: identifier,
            deviceName: "Send mutation fixture",
            deviceType: "14",
          }),
        }),
      );
      const { id: deviceId } = await expectJson<{ id: string }>(
        await request(`/api/devices/identifier/${identifier}`, {
          headers: owner,
        }),
      );
      const { id: sendId } = await expectJson<{ id: string }>(
        await request("/api/sends", {
          method: "POST",
          headers: owner,
          body: JSON.stringify({
            type: 0,
            name: "encrypted-send-mutation-fixture",
            key: "encrypted-key",
            authType: 1,
            password: `fixture-${crypto.randomUUID()}`,
            text: { text: "encrypted-text" },
            deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
          }),
        }),
      );
      const snapshot = () =>
        context.database
          .prepare(`SELECT send.*,
          (SELECT revision_date FROM user_revisions WHERE user_id = send.user_id) AS revision,
          (SELECT COUNT(*) FROM audit_logs WHERE action = 'send.delete.bulk'
            AND actor_user_id = send.user_id) AS bulk_delete_audits,
          (SELECT COUNT(*) FROM audit_logs WHERE target_id = send.id) AS send_audits
          FROM sends send WHERE send.id = ?`)
          .bind(sendId)
          .first();
      const before = await snapshot();
      const executeBatch = D1Dialect.prototype.batch;
      let deactivated = false;
      const spy = vi
        .spyOn(D1Dialect.prototype, "batch")
        .mockImplementation(async function (this: D1Dialect, queries) {
          const changesSend = queries.some((query) =>
            ("sql" in query ? query : query.compile()).sql.startsWith(
              'update "sends"',
            ),
          );
          if (!deactivated && changesSend) {
            deactivated = true;
            const response = await request(
              `/api/devices/${deviceId}/deactivate`,
              {
                method: "POST",
                headers: owner,
              },
            );
            assert.equal(response.status, 200);
          }
          return executeBatch.call(this, queries);
        });
      try {
        const sendPath = `/api/sends/${sendId}`;
        const mutation = {
          edit: {
            path: sendPath,
            method: "PUT",
            body: { password: `fixture-${crypto.randomUUID()}` },
          },
          disable: { path: sendPath, method: "PUT", body: { disabled: true } },
          "remove-auth": { path: `${sendPath}/remove-auth`, method: "PUT" },
          "remove-password": {
            path: `${sendPath}/remove-password`,
            method: "PUT",
          },
          delete: { path: sendPath, method: "DELETE" },
          "bulk-delete": {
            path: "/api/edgewarden/sends/delete",
            method: "POST",
            body: { ids: [sendId] },
          },
        }[operation];
        const response = await request(mutation.path, {
          method: mutation.method,
          headers: { ...owner, authorization: `Bearer ${access_token}` },
          ...("body" in mutation
            ? { body: JSON.stringify(mutation.body) }
            : {}),
        });
        assert.ok(deactivated);
        assert.equal(response.status, 401, await response.text());
        assert.deepEqual(await snapshot(), before);
      } finally {
        spy.mockRestore();
        await context.database
          .prepare("DELETE FROM sends WHERE id = ?")
          .bind(sendId)
          .run();
      }
    },
  );

  test("advances revision and audit once for concurrent Send deletion", async () => {
    const auth = {
      authorization: `Bearer ${context.accessToken}`,
      "content-type": "application/json",
    };
    const created = await request("/api/sends", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        type: 0,
        name: "concurrent-delete-send",
        key: "encrypted-key",
        text: { text: "encrypted-text", hidden: false },
        deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
      }),
    });
    assert.equal(created.status, 200, await created.clone().text());
    const sendId = (await created.json<{ id: string }>()).id;
    const owner = await context.database
      .prepare("SELECT user_id FROM sends WHERE id = ?")
      .bind(sendId)
      .first<{ user_id: string }>();
    assert.ok(owner);
    const before = await context.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
      .bind(owner.user_id)
      .first<{ revision_date: number }>();
    assert.ok(before);

    const responses = await Promise.all([
      request(`/api/sends/${sendId}`, { method: "DELETE", headers: auth }),
      request(`/api/sends/${sendId}`, { method: "DELETE", headers: auth }),
    ]);
    assert.ok(responses.some((response) => response.status === 200));
    assert.ok(
      responses.every((response) => [200, 404].includes(response.status)),
    );
    const after = await context.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
      .bind(owner.user_id)
      .first<{ revision_date: number }>();
    assert.equal(after?.revision_date, before.revision_date + 1);
    assert.equal(
      await context.database
        .prepare(
          "SELECT COUNT(*) AS count FROM audit_logs WHERE action = 'send.delete' AND target_id = ?",
        )
        .bind(sendId)
        .first<{ count: number }>()
        .then((row) => Number(row?.count)),
      1,
    );
  });

  test("rolls back Send deletion when its audit tombstone cannot be written", async () => {
    const auth = {
      authorization: `Bearer ${context.accessToken}`,
      "content-type": "application/json",
    };
    const created = await request("/api/sends", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        type: 0,
        name: "atomic-delete-audit-send",
        key: "encrypted-key",
        text: { text: "encrypted-text", hidden: false },
        deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
      }),
    });
    assert.equal(created.status, 200, await created.clone().text());
    const sendId = (await created.json<{ id: string }>()).id;
    const before = await context.database
      .prepare("SELECT deletion_date FROM sends WHERE id = ?")
      .bind(sendId)
      .first<{ deletion_date: number }>();
    assert.ok(before);

    await context.database
      .prepare(
        `
				CREATE TRIGGER test_fail_atomic_send_delete_audit
				BEFORE INSERT ON audit_logs
				WHEN NEW.action = 'send.delete'
				BEGIN
					SELECT RAISE(ABORT, 'simulated audit outage');
				END
			`,
      )
      .run();
    try {
      const failed = await request(`/api/sends/${sendId}`, {
        method: "DELETE",
        headers: auth,
      });
      assert.equal(failed.status, 500);
      const unchanged = await context.database
        .prepare("SELECT deletion_date FROM sends WHERE id = ?")
        .bind(sendId)
        .first<{ deletion_date: number }>();
      assert.equal(unchanged?.deletion_date, before.deletion_date);
    } finally {
      await context.database
        .prepare("DROP TRIGGER IF EXISTS test_fail_atomic_send_delete_audit")
        .run();
    }

    const deleted = await request(`/api/sends/${sendId}`, {
      method: "DELETE",
      headers: auth,
    });
    assert.equal(deleted.status, 200, await deleted.clone().text());
    assert.ok(
      await context.database
        .prepare(
          "SELECT 1 FROM audit_logs WHERE action = 'send.delete' AND target_id = ? AND is_tombstone = 1",
        )
        .bind(sendId)
        .first(),
    );
  });

  test("bulk deletes only owned Sends and requests one vault refresh", async () => {
    const createSend = async (token: string, name: string) => {
      const response = await request("/api/sends", {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          type: 0,
          name,
          key: "encrypted-key",
          text: { text: "encrypted-text", hidden: false },
          deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
        }),
      });
      assert.equal(response.status, 200, await response.clone().text());
      return (await response.json<{ id: string }>()).id;
    };
    const ownedId = await createSend(
      context.accessToken,
      "encrypted-bulk-send",
    );
    const otherUserId = await createSend(
      context.memberAccessToken,
      "encrypted-other-send",
    );
    const originalRealtime = context.bindings.REALTIME;
    const broadcasts: { userId: string; message: unknown }[] = [];
    context.bindings.REALTIME = {
      getByName: (userId: string) => ({
        fetch: async (_input: string, init?: RequestInit) => {
          broadcasts.push({ userId, message: JSON.parse(String(init?.body)) });
          return new Response(null, { status: 204 });
        },
      }),
    } as unknown as CloudflareBindings["REALTIME"];
    try {
      const bulkDelete = () =>
        request("/api/edgewarden/sends/delete", {
          method: "POST",
          headers: {
            authorization: `Bearer ${context.accessToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ ids: [ownedId, otherUserId] }),
        });
      assert.equal((await bulkDelete()).status, 200);
      assert.equal((await bulkDelete()).status, 200);
    } finally {
      context.bindings.REALTIME = originalRealtime;
    }
    const ownedTombstone = await context.database
      .prepare("SELECT user_id, deletion_date FROM sends WHERE id = ?")
      .bind(ownedId)
      .first<{ user_id: string; deletion_date: number }>();
    assert.ok(ownedTombstone);
    assert.ok(ownedTombstone.deletion_date <= Math.floor(Date.now() / 1000));
    const revision = await context.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
      .bind(ownedTombstone.user_id)
      .first<number>("revision_date");
    assert.deepEqual(broadcasts, [
      {
        userId: ownedTombstone.user_id,
        message: {
          type: "vault-revision",
          revisionDate: revision,
          userId: ownedTombstone.user_id,
        },
      },
    ]);
    const hidden = await request(`/api/sends/${ownedId}`, {
      headers: { authorization: `Bearer ${context.accessToken}` },
    });
    assert.equal(hidden.status, 404);
    assert.equal(
      await context.database
        .prepare("SELECT COUNT(*) AS count FROM sends WHERE id = ?")
        .bind(otherUserId)
        .first<{ count: number }>()
        .then((row) => Number(row?.count)),
      1,
    );
  });
}
