import assert from "node:assert/strict";
import { test, vi } from "vitest";
import { verifyJWT } from "../utils/jwt";
import type { WorkerBindings } from "../worker-bindings";

export interface AuthScenarioContext {
  readonly bindings: WorkerBindings;
  readonly database: D1Database;
  accessToken: string;
  refreshToken: string;
  memberAccessToken: string;
  request: (
    path: string,
    init?: RequestInit,
    executionContext?: ExecutionContext,
  ) => Promise<Response>;
  email: string;
  memberEmail: string;
  masterPasswordHash: string;
  adminPassword: string;
}

export function registerAuthScenarios(context: AuthScenarioContext): void {
  const request = context.request;
  const EMAIL = context.email;
  const MEMBER_EMAIL = context.memberEmail;
  const MASTER_PASSWORD_HASH = context.masterPasswordHash;
  const ADMIN_PASSWORD = context.adminPassword;
  test("rejects invalid registration payloads through Valibot", async () => {
    const response = await request("/api/edgewarden/accounts/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "not-an-email" }),
    });
    assert.equal(response.status, 400);
  });

  test("requires the deployment admin password for the first account", async () => {
    const config = await request("/api/config");
    assert.equal(config.status, 200);
    const configBody = await config.json<{
      registration: Record<string, unknown>;
    }>();
    assert.deepEqual(configBody.registration, {
      signupsAllowed: true,
      invitationsAllowed: true,
      bootstrapRequired: true,
      adminPasswordConfigured: true,
    });
    assert.equal(JSON.stringify(configBody).includes(ADMIN_PASSWORD), false);
    const nativeStart = await request(
      "/identity/accounts/register/send-verification-email",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: "bootstrap-rejected@example.com" }),
      },
    );
    assert.equal(nativeStart.status, 403);

    for (const adminPassword of [undefined, "incorrect-password"]) {
      const response = await request("/api/edgewarden/accounts/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: "bootstrap-rejected@example.com",
          masterPasswordHash: MASTER_PASSWORD_HASH,
          key: "encrypted-user-key",
          kdf: 0,
          kdfIterations: 600_000,
          adminPassword,
        }),
      });
      assert.equal(response.status, 403);
    }
  });

  test("registers, logs in and returns the generated KDF settings", async () => {
    const registration = await request("/api/edgewarden/accounts/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: EMAIL,
        name: "API Test",
        masterPasswordHash: MASTER_PASSWORD_HASH,
        key: "encrypted-user-key",
        kdf: 0,
        kdfIterations: 600_000,
        adminPassword: ADMIN_PASSWORD,
      }),
    });
    assert.equal(registration.status, 204);

    const prelogin = await request("/identity/accounts/prelogin", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: EMAIL }),
    });
    assert.equal(prelogin.status, 200);
    assert.deepEqual(
      await prelogin
        .json<{
          kdf: number;
          kdfIterations: number;
          kdfSettings: { kdfType: number; iterations: number };
          salt: string;
        }>()
        .then((body) => [
          body.kdf,
          body.kdfIterations,
          body.kdfSettings.kdfType,
          body.kdfSettings.iterations,
          body.salt,
        ]),
      [0, 600_000, 0, 600_000, EMAIL],
    );

    const passwordPrelogin = await request(
      "/identity/accounts/prelogin/password",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: EMAIL }),
      },
    );
    assert.equal(passwordPrelogin.status, 200);
    assert.deepEqual(
      await passwordPrelogin
        .json<{ kdf: number; kdfIterations: number }>()
        .then((body) => [body.kdf, body.kdfIterations]),
      [0, 600_000],
    );

    const form = new URLSearchParams({
      grant_type: "password",
      username: EMAIL,
      password: MASTER_PASSWORD_HASH,
      deviceIdentifier: "api-test-device",
      deviceName: "API Test Device",
      deviceType: "SDK",
      DevicePushToken: "must-not-be-stored-while-relay-is-disabled",
    });
    const login = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form,
    });
    assert.equal(login.status, 200, await login.clone().text());
    const tokenBody = await login.json<{
      token_type: string;
      access_token: string;
      refresh_token: string;
      userDecryptionOptions: Record<string, unknown>;
      UserDecryptionOptions?: Record<string, unknown>;
    }>();
    assert.equal(tokenBody.token_type, "Bearer");
    assert.ok("AccountKeys" in tokenBody);
    assert.equal("accountKeys" in tokenBody, false);
    assert.ok(tokenBody.userDecryptionOptions);
    assert.equal("UserDecryptionOptions" in tokenBody, false);
    context.accessToken = tokenBody.access_token;
    context.refreshToken = tokenBody.refresh_token;
    const encodedEmail = btoa(EMAIL)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const knownDevice = await request("/api/devices/knowndevice", {
      headers: {
        "X-Request-Email": encodedEmail,
        "X-Device-Identifier": "api-test-device",
      },
    });
    assert.equal(knownDevice.status, 200);
    assert.equal(await knownDevice.json<boolean>(), true);
    assert.equal(
      await request("/api/devices/knowndevice", {
        headers: {
          "X-Request-Email": encodedEmail,
          "X-Device-Identifier": "unknown-device",
        },
      }).then((response) => response.json<boolean>()),
      false,
    );
    assert.deepEqual(
      await context.database
        .prepare(
          "SELECT type, push_token, push_uuid FROM devices WHERE device_identifier = ?",
        )
        .bind("api-test-device")
        .first(),
      { type: 21, push_token: null, push_uuid: null },
    );
    const disabledPushUpdate = await request(
      "/api/devices/identifier/api-test-device/token",
      {
        method: "PUT",
        headers: {
          authorization: `Bearer ${context.accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ pushToken: "also-must-not-be-stored" }),
      },
    );
    assert.equal(disabledPushUpdate.status, 200);
    assert.deepEqual(
      await context.database
        .prepare(
          "SELECT push_token, push_uuid FROM devices WHERE device_identifier = ?",
        )
        .bind("api-test-device")
        .first(),
      { push_token: null, push_uuid: null },
    );
  });

  test("retries mobile push registration and reconciles late relay responses", async () => {
    const originalFetch = globalThis.fetch;
    const previousInstallationId = context.bindings.PUSH_INSTALLATION_ID;
    const previousInstallationKey = context.bindings.PUSH_INSTALLATION_KEY;
    context.bindings.PUSH_INSTALLATION_ID = "test-push-installation";
    context.bindings.PUSH_INSTALLATION_KEY = "test-push-key";
    vi.stubGlobal("caches", { default: null });
    const registrations: { deviceId: string; pushToken: string }[] = [];
    const deletions: { id: string }[] = [];
    const relayDevices = new Map<string, string>();
    let paused: {
      token: string;
      started: PromiseWithResolvers<string>;
      finish: PromiseWithResolvers<void>;
    } | null = null;
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        if (url === "https://identity.bitwarden.com/connect/token") {
          return Response.json({
            access_token: "relay-token",
            expires_in: 600,
          });
        }
        if (url === "https://push.bitwarden.com/push/register") {
          const registration = JSON.parse(
            String(init?.body),
          ) as (typeof registrations)[number];
          registrations.push(registration);
          if (registrations.length === 1)
            return new Response(null, { status: 503 });
          if (paused?.token === registration.pushToken) {
            paused.started.resolve(registration.deviceId);
            await paused.finish.promise;
          }
          relayDevices.set(registration.deviceId, registration.pushToken);
          return new Response(null, { status: 200 });
        }
        if (url === "https://push.bitwarden.com/push/delete") {
          const deletion = JSON.parse(String(init?.body)) as { id: string };
          deletions.push(deletion);
          relayDevices.delete(deletion.id);
          return new Response(null, { status: 200 });
        }
        return originalFetch(input, init);
      });
    const register = (pushToken = "new-mobile-token") =>
      request("/api/devices/identifier/api-test-device/token", {
        method: "PUT",
        headers: {
          authorization: `Bearer ${context.accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ pushToken }),
      });
    try {
      const failed = await register();
      assert.equal(failed.status, 502);
      const retried = await register();
      assert.equal(retried.status, 200);
      assert.equal(registrations.length, 2);
      assert.equal(registrations[0].pushToken, "new-mobile-token");
      assert.match(registrations[0].deviceId, /^[0-9a-f-]{36}$/);
      assert.deepEqual(registrations[0], registrations[1]);

      const clear = () =>
        request("/api/devices/identifier/api-test-device/clear-token", {
          method: "PUT",
          headers: { authorization: `Bearer ${context.accessToken}` },
        });
      assert.equal((await clear()).status, 200);
      assert.equal((await clear()).status, 200);
      assert.deepEqual(deletions, [{ id: registrations[0].deviceId }]);
      assert.deepEqual(
        await context.database
          .prepare(
            "SELECT push_token, push_uuid FROM devices WHERE device_identifier = ?",
          )
          .bind("api-test-device")
          .first(),
        { push_token: null, push_uuid: null },
      );

      for (const clearBeforeReplacing of [false, true]) {
        const old = {
          token: "slow-registration",
          started: Promise.withResolvers<string>(),
          finish: Promise.withResolvers<void>(),
        };
        paused = old;
        const slowResponse = register(old.token);
        try {
          const oldId = await Promise.race([
            old.started.promise,
            slowResponse.then((result) => {
              throw new Error(
                `Slow relay registration finished early with HTTP ${result.status}`,
              );
            }),
          ]);
          if (clearBeforeReplacing) assert.equal((await clear()).status, 200);
          assert.equal((await register("replacement-token")).status, 200);
          const replacement = registrations.at(-1);
          assert.ok(replacement);
          assert.equal(replacement.deviceId !== oldId, clearBeforeReplacing);
          old.finish.resolve();
          assert.equal(
            (await slowResponse).status,
            clearBeforeReplacing ? 502 : 200,
          );
          assert.deepEqual(
            [...relayDevices],
            [[replacement.deviceId, "replacement-token"]],
          );
          assert.equal(
            deletions.filter(({ id }) => id === oldId).length,
            clearBeforeReplacing ? 2 : 0,
          );
          assert.equal((await clear()).status, 200);
        } finally {
          old.finish.resolve();
          await slowResponse;
          paused = null;
        }
      }
    } finally {
      fetchMock.mockRestore();
      vi.unstubAllGlobals();
      context.bindings.PUSH_INSTALLATION_ID = previousInstallationId;
      context.bindings.PUSH_INSTALLATION_KEY = previousInstallationKey;
      await context.database
        .prepare(
          "UPDATE devices SET push_token = NULL, push_uuid = NULL WHERE device_identifier = ?",
        )
        .bind("api-test-device")
        .run();
    }
  });

  test("registers a V2 account with an email-bound token and imports sealed items", async () => {
    const email = `native-${crypto.randomUUID()}@example.com`;
    const path = "/identity/accounts/register";
    const post = (action: string, body: unknown) =>
      request(`${path}/${action}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    const started = await post("send-verification-email", {
      email,
      name: "Native V2",
    });
    assert.equal(started.status, 200, await started.clone().text());
    const emailVerificationToken = await started.json<string>();
    assert.equal(
      (
        await post("verification-email-clicked", {
          email,
          emailVerificationToken,
        })
      ).status,
      200,
    );
    const masterPasswordAuthenticationHash = "v2-registration-auth-hash";
    const salt = "native-registration-salt";
    const kdf = { kdfType: 0, iterations: 600_000 };
    const containedKeyId = "1234567890abcdef".repeat(2);
    const body = {
      email,
      emailVerificationToken,
      masterPasswordAuthentication: {
        salt,
        kdf,
        masterPasswordAuthenticationHash,
      },
      masterPasswordUnlock: {
        salt,
        kdf,
        containedKeyId,
        masterKeyWrappedUserKey: "2.YQ==|Yg==|Yw==",
      },
      accountKeys: {
        publicKeyEncryptionKeyPair: {
          publicKey: "public",
          signedPublicKey: "signed",
          wrappedPrivateKey: "7.YQ==",
        },
        signatureKeyPair: {
          signatureAlgorithm: "ed25519",
          wrappedSigningKey: "7.Yg==",
          verifyingKey: "verify",
        },
        securityState: { securityVersion: 1, securityState: "state" },
      },
    };
    try {
      assert.equal(
        (await post("finish", { ...body, email: "other@example.com" })).status,
        400,
      );
      assert.equal(
        (
          await post("finish", {
            ...body,
            masterPasswordAuthentication: {
              ...body.masterPasswordAuthentication,
              salt: "wrong",
            },
          })
        ).status,
        400,
      );
      assert.equal(
        (
          await post("finish", {
            ...body,
            masterPasswordUnlock: {
              ...body.masterPasswordUnlock,
              containedKeyId: null,
            },
          })
        ).status,
        400,
      );
      const savedPolicy = await context.database
        .prepare(
          "SELECT value FROM config WHERE key = 'registration.policy.v1'",
        )
        .first<string>("value");
      try {
        await context.database
          .prepare(
            "INSERT OR REPLACE INTO config (key, value) VALUES ('registration.policy.v1', ?)",
          )
          .bind(
            JSON.stringify({ signupsAllowed: false, invitationsAllowed: true }),
          )
          .run();
        assert.equal((await post("finish", body)).status, 403);
      } finally {
        if (savedPolicy === null) {
          await context.database
            .prepare("DELETE FROM config WHERE key = 'registration.policy.v1'")
            .run();
        } else {
          await context.database
            .prepare(
              "UPDATE config SET value = ? WHERE key = 'registration.policy.v1'",
            )
            .bind(savedPolicy)
            .run();
        }
      }
      const finished = await post("finish", body);
      assert.equal(finished.status, 200, await finished.clone().text());
      assert.deepEqual(await finished.json(), { object: "registerFinish" });
      assert.equal((await post("finish", body)).status, 400);
      const credentials = await context.database
        .prepare(`SELECT name, email_verified, master_password_salt,
        user_key_id, private_key, signed_public_key, signature_algorithm, wrapped_signing_key, verifying_key, security_state
        FROM users WHERE email = ?`)
        .bind(email)
        .first();
      assert.deepEqual(credentials, {
        name: "Native V2",
        email_verified: 0,
        master_password_salt: salt,
        user_key_id: containedKeyId,
        private_key: "7.YQ==",
        signed_public_key: "signed",
        signature_algorithm: "ed25519",
        wrapped_signing_key: "7.Yg==",
        verifying_key: "verify",
        security_state: "state",
      });
      const loggedIn = await request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "password",
          username: email,
          password: masterPasswordAuthenticationHash,
        }),
      });
      assert.equal(loggedIn.status, 200, await loggedIn.clone().text());
      const { access_token } = await loggedIn.json<{ access_token: string }>();
      const headers = {
        authorization: `Bearer ${access_token}`,
        "content-type": "application/json",
      };
      const folderName = "7.Zm9sZGVy";
      const cipher = {
        type: 2,
        name: "",
        key: "7.a2V5",
        data: JSON.stringify({
          format_version: 1,
          wrapped_cek: "7.Y2Vr",
          envelope: "7.Y29udGVudA==",
        }),
        encryptedByKeyId: containedKeyId,
        archivedDate: "2026-07-08T09:10:11.000Z",
      };
      const importVault = (encryptedByKeyId: string) =>
        request("/api/ciphers/import?returnCipherMap=1", {
          method: "POST",
          headers,
          body: JSON.stringify({
            folders: [{ name: folderName }],
            ciphers: [{ ...cipher, encryptedByKeyId }],
            folderRelationships: [{ key: 0, value: 0 }],
          }),
        });
      assert.equal((await importVault("a".repeat(32))).status, 422);
      const imported = await importVault(containedKeyId);
      assert.equal(imported.status, 200, await imported.clone().text());
      const { cipherMap } = await imported.json<{
        cipherMap: Array<{ id: string }>;
      }>();
      const sync = await request("/api/sync", { headers });
      assert.equal(sync.status, 200, await sync.clone().text());
      const synced = await sync.json<{
        folders: Array<{ id: string; name: string }>;
        ciphers: Array<{
          id: string;
          folderId: string;
          name: string | null;
          key: string;
          data: string;
          archivedDate: string;
        }>;
      }>();
      assert.equal(synced.folders.length, 1);
      assert.equal(synced.folders[0].name, folderName);
      assert.equal(synced.ciphers.length, 1);
      const [item] = synced.ciphers;
      assert.equal(item.id, cipherMap[0].id);
      assert.equal(item.folderId, synced.folders[0].id);
      assert.equal(item.name, null);
      assert.equal(item.key, cipher.key);
      assert.equal(item.data, cipher.data);
      assert.equal(item.archivedDate, cipher.archivedDate);
    } finally {
      await context.database
        .prepare("DELETE FROM users WHERE email = ?")
        .bind(email)
        .run();
    }
  });

  test("registers a non-admin account for authorization tests", async () => {
    const registration = await request("/api/edgewarden/accounts/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: MEMBER_EMAIL,
        name: "Member Test",
        masterPasswordHash: MASTER_PASSWORD_HASH,
        key: "encrypted-member-key",
        kdf: 0,
        kdfIterations: 600_000,
      }),
    });
    assert.equal(registration.status, 204);

    const login = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: MEMBER_EMAIL,
        password: MASTER_PASSWORD_HASH,
        deviceIdentifier: "member-test-device",
        deviceName: "Member Test Device",
        deviceType: "0",
      }),
    });
    assert.equal(login.status, 200, await login.clone().text());
    context.memberAccessToken = (
      await login.json<{ access_token: string }>()
    ).access_token;
  });

  test("blocks registration without an invite when public signups are disabled", async () => {
    (context.bindings as unknown as Record<string, unknown>).SIGNUPS_ALLOWED =
      "false";
    try {
      const response = await request("/api/edgewarden/accounts/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: "closed-registration@example.com",
          masterPasswordHash: MASTER_PASSWORD_HASH,
          key: "encrypted-key",
          kdf: 0,
          kdfIterations: 600_000,
        }),
      });
      assert.equal(response.status, 403);
    } finally {
      (context.bindings as unknown as Record<string, unknown>).SIGNUPS_ALLOWED =
        "true";
    }
  });

  test("reuses refresh tokens so a lost response can be retried", async () => {
    const previousRefreshToken = context.refreshToken;
    const refreshed = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: previousRefreshToken,
      }),
    });
    assert.equal(refreshed.status, 200, await refreshed.clone().text());
    const tokens = await refreshed.json<{
      access_token: string;
      refresh_token: string;
    }>();
    context.accessToken = tokens.access_token;
    context.refreshToken = tokens.refresh_token;
    assert.equal(context.refreshToken, previousRefreshToken);

    const retry = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: previousRefreshToken,
      }),
    });
    assert.equal(retry.status, 200, await retry.clone().text());
  });

  test("allows concurrent refreshes with the same reusable token", async () => {
    const previousRefreshToken = context.refreshToken;
    const rotate = () =>
      request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: previousRefreshToken,
        }),
      });
    const responses = await Promise.all([rotate(), rotate()]);
    assert.deepEqual(
      responses.map((response) => response.status),
      [200, 200],
    );
    const tokens = await responses[0].json<{
      access_token: string;
      refresh_token: string;
    }>();
    context.accessToken = tokens.access_token;
    context.refreshToken = tokens.refresh_token;
    assert.equal(context.refreshToken, previousRefreshToken);
  });

  test("delivers the stored password hint only to the account email", async () => {
    const {
      EMAIL: binding,
      EMAIL_FROM: from,
      EMAIL_PROVIDER: provider,
    } = context.bindings;
    const messages: EmailMessageBuilder[] = [];
    const hint = "<test & non-secret>";
    await context.database
      .prepare("UPDATE users SET master_password_hint = ? WHERE email = ?")
      .bind(hint, EMAIL)
      .run();
    context.bindings.EMAIL = {
      async send(message) {
        if ("to" in message && "subject" in message) messages.push(message);
        return { messageId: "password-hint-test" };
      },
    };
    context.bindings.EMAIL_FROM = "vault@example.com";
    context.bindings.EMAIL_PROVIDER = "cloudflare";
    try {
      for (const email of ["unregistered@example.com", EMAIL.toUpperCase()]) {
        const response = await request("/api/accounts/password-hint", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email }),
        });
        assert.equal(response.status, 204);
        assert.equal(await response.text(), "");
      }
      assert.equal(messages.length, 1);
      assert.equal(messages[0]?.to, EMAIL);
      assert.ok(messages[0]?.text?.includes(hint));
      assert.ok(messages[0]?.html?.includes("&lt;test &amp; non-secret&gt;"));
    } finally {
      context.bindings.EMAIL = binding;
      context.bindings.EMAIL_FROM = from;
      context.bindings.EMAIL_PROVIDER = provider;
      await context.database
        .prepare("UPDATE users SET master_password_hint = NULL WHERE email = ?")
        .bind(EMAIL)
        .run();
    }
  });

  test("keeps concurrent first logins for one device valid", async () => {
    const deviceIdentifier = `concurrent-${crypto.randomUUID()}`;
    const login = () =>
      request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "password",
          username: EMAIL,
          password: MASTER_PASSWORD_HASH,
          deviceIdentifier,
          deviceName: "Concurrent device",
          deviceType: "0",
        }),
      });
    const responses = await Promise.all([login(), login()]);
    assert.deepEqual(
      responses.map((response) => response.status),
      [200, 200],
    );
    const tokens = await Promise.all(
      responses.map((response) =>
        response.json<{ access_token: string; refresh_token: string }>(),
      ),
    );
    for (const token of tokens) {
      assert.equal(
        (
          await request("/api/accounts/profile", {
            headers: { authorization: `Bearer ${token.access_token}` },
          })
        ).status,
        200,
      );
    }
  });

  test("selects and revokes only the requested web account in a shared cookie jar", async () => {
    const post = (
      selector: string,
      cookie: string,
      form: Record<string, string>,
      endpoint = "token",
    ) =>
      request(`/identity/connect/${endpoint}`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "X-Edgewarden-Account": selector,
          cookie,
        },
        body: new URLSearchParams(form),
      });
    async function login(username: string) {
      const result = await post("new", "", {
        grant_type: "password",
        client_id: "web",
        username,
        password: MASTER_PASSWORD_HASH,
        deviceIdentifier: "shared-web-device",
        deviceType: "14",
      });
      assert.equal(result.status, 200, await result.clone().text());
      const { web_account } = await result.json<{
        web_account: { id: string; email: string };
      }>();
      assert.equal(web_account.email, username);
      const cookie = result.headers.get("set-cookie")?.split(";")[0] ?? "";
      assert.ok(cookie.includes(`edgewarden_refresh_${web_account.id}=`));
      return { id: web_account.id, cookie };
    }
    const a = await login(EMAIL);
    const b = await login(MEMBER_EMAIL);
    const jar = `${a.cookie}; ${b.cookie}`;
    const refresh = (id: string, cookie = jar) =>
      post(id, cookie, { grant_type: "refresh_token", client_id: "web" });
    for (const { id } of [a, b]) {
      const result = await refresh(id);
      assert.equal(result.status, 200);
      assert.equal(
        (await result.json<{ web_account: { id: string } }>()).web_account.id,
        id,
      );
    }
    assert.equal(
      (await refresh(a.id, b.cookie.replace(b.id, a.id))).status,
      400,
    );
    assert.equal((await refresh(a.id, b.cookie)).status, 400);
    const revoked = await post(a.id, jar, { token: "" }, "revocation");
    assert.equal(revoked.status, 200);
    assert.ok(revoked.headers.get("set-cookie")?.includes(`refresh_${a.id}=`));
    assert.equal((await refresh(a.id)).status, 400);
    assert.equal((await refresh(b.id)).status, 200);
  });

  test("keeps web refresh tokens out of JavaScript-readable responses", async () => {
    const login = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        client_id: "web",
        username: EMAIL,
        password: MASTER_PASSWORD_HASH,
      }),
    });
    assert.equal(login.status, 200, await login.clone().text());
    const body = await login.json<Record<string, unknown>>();
    assert.equal("refresh_token" in body, false);
    const cookie = login.headers.get("set-cookie") ?? "";
    assert.match(cookie, /edgewarden_refresh=/);
    assert.match(cookie, /HttpOnly/i);
    assert.match(cookie, /SameSite=Strict/i);

    const refreshed = await request("/identity/connect/token", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: cookie.split(";")[0],
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: "web",
      }),
    });
    assert.equal(refreshed.status, 200, await refreshed.clone().text());
    assert.equal(
      "refresh_token" in (await refreshed.json<Record<string, unknown>>()),
      false,
    );
    const refreshedCookie =
      (refreshed.headers.get("set-cookie") ?? "").split(";")[0] ||
      cookie.split(";")[0];
    const migrated = await request("/identity/connect/token", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "X-Edgewarden-Account": "legacy",
        cookie: refreshedCookie,
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: "web",
      }),
    });
    assert.equal(migrated.status, 200);
    const { web_account } = await migrated.json<{
      web_account: { id: string };
    }>();
    const updated = migrated.headers.get("set-cookie") ?? "";
    assert.ok(updated.includes(`edgewarden_refresh_${web_account.id}=`));
    assert.match(updated, /edgewarden_refresh=;[^,]*Max-Age=0/i);
    const revoked = await request("/identity/connect/revocation", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: refreshedCookie,
      },
      body: new URLSearchParams(),
    });
    assert.equal(revoked.status, 200, await revoked.clone().text());
    assert.match(revoked.headers.get("set-cookie") ?? "", /Max-Age=0/i);
    const replay = await request("/identity/connect/token", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: refreshedCookie,
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: "web",
      }),
    });
    assert.equal(replay.status, 400);
  });

  test("returns refresh tokens to the official web OAuth client and preserves its client ID", async () => {
    const call = (form: Record<string, string>) =>
      request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(form),
      });
    const login = await call({
      grant_type: "password",
      client_id: "web",
      scope: "api offline_access",
      username: EMAIL,
      password: MASTER_PASSWORD_HASH,
    });
    assert.equal(login.status, 200, await login.clone().text());
    assert.equal(login.headers.get("set-cookie"), null);
    const initial = await login.json<{
      access_token: string;
      refresh_token: string;
    }>();
    const claims = await verifyJWT(
      initial.access_token,
      context.bindings.JWT_SECRET,
    );
    assert.equal(claims?.client_id, "web");
    assert.ok(initial.refresh_token);

    // The official web client takes client_id from the access token and sends
    // the refresh token in the form on its next request.
    const refresh = await call({
      grant_type: "refresh_token",
      client_id: claims.client_id,
      refresh_token: initial.refresh_token,
    });
    assert.equal(refresh.status, 200, await refresh.clone().text());
    assert.equal(refresh.headers.get("set-cookie"), null);
    const renewed = await refresh.json<{
      access_token: string;
      refresh_token: string;
    }>();
    assert.equal(renewed.refresh_token, initial.refresh_token);
    assert.equal(
      (await verifyJWT(renewed.access_token, context.bindings.JWT_SECRET))
        ?.client_id,
      "web",
    );
  });

  test("revokes an explicit refresh token idempotently", async () => {
    const login = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: EMAIL,
        password: MASTER_PASSWORD_HASH,
        deviceIdentifier: `revocation-${crypto.randomUUID()}`,
        deviceName: "Revocation test",
        deviceType: "14",
      }),
    });
    assert.equal(login.status, 200, await login.clone().text());
    const refreshToken = (await login.json<{ refresh_token: string }>())
      .refresh_token;
    const revoke = () =>
      request("/identity/connect/revocation", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ token: refreshToken }),
      });
    assert.equal((await revoke()).status, 200);
    assert.equal((await revoke()).status, 200);
    const replay = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: refreshToken,
      }),
    });
    assert.equal(replay.status, 400);
  });

  test("persists account login lockout across requests", async () => {
    const payload = new URLSearchParams({
      grant_type: "password",
      username: "missing-account@example.com",
      password: "invalid-password-hash",
    });
    for (let attempt = 0; attempt < 5; attempt++) {
      const response = await request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: payload,
      });
      assert.equal(response.status, 400);
    }
    const locked = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: payload,
    });
    assert.equal(locked.status, 429);
    const stored = await context.database
      .prepare("SELECT identifier_hash FROM login_attempts LIMIT 1")
      .first<{ identifier_hash: string }>();
    assert.ok(stored);
    assert.notEqual(stored.identifier_hash, "missing-account@example.com");
  });

  test("issues dedicated realtime tickets and rejects invalid websocket tickets", async () => {
    const originalRealtime = context.bindings.REALTIME;
    context.bindings.REALTIME = {
      getByName: () => ({ fetch: async () => new Response(null) }),
    } as unknown as CloudflareBindings["REALTIME"];
    try {
      const ticketResponse = await request("/api/notifications/token", {
        method: "POST",
        headers: { authorization: `Bearer ${context.accessToken}` },
      });
      assert.equal(
        ticketResponse.status,
        200,
        await ticketResponse.clone().text(),
      );
      const ticket = await ticketResponse.json<{
        token: string;
        expiresIn: number;
        object: string;
      }>();
      assert.equal(typeof ticket.token, "string");
      assert.deepEqual(
        [ticket.expiresIn, ticket.object],
        [60, "realtimeTicket"],
      );

      const invalid = await request("/api/notifications/hub?ticket=invalid", {
        headers: { Upgrade: "websocket" },
      });
      assert.equal(invalid.status, 401);
    } finally {
      context.bindings.REALTIME = originalRealtime;
    }
  });

  test("invalidates an issued realtime ticket when its device is removed", async () => {
    const deviceIdentifier = crypto.randomUUID();
    const login = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: EMAIL,
        password: MASTER_PASSWORD_HASH,
        deviceIdentifier,
        deviceName: "Disposable ticket device",
        deviceType: "14",
      }),
    });
    assert.equal(login.status, 200, await login.clone().text());
    const { access_token: token } = await login.json<{
      access_token: string;
    }>();
    const ticketFor = async (accessToken: string) => {
      const issued = await request("/api/notifications/token", {
        method: "POST",
        headers: { authorization: `Bearer ${accessToken}` },
      });
      assert.equal(issued.status, 200);
      return (await issued.json<{ token: string }>()).token;
    };
    const ticket = await ticketFor(token);
    const unaffectedTicket = await ticketFor(context.accessToken);
    const connect = (value: string) =>
      request(`/api/notifications/hub?ticket=${encodeURIComponent(value)}`, {
        headers: { Upgrade: "websocket" },
      });
    const device = await context.database
      .prepare(
        "SELECT user_id, id, session_stamp FROM devices WHERE device_identifier = ?",
      )
      .bind(deviceIdentifier)
      .first<{ user_id: string; id: string; session_stamp: string }>();
    assert.ok(device?.session_stamp);
    const broadcasts: unknown[] = [];
    const originalRealtime = context.bindings.REALTIME;
    context.bindings.REALTIME = {
      getByName: () => ({
        fetch: async (input: Request | string, init?: RequestInit) => {
          if (typeof input === "string" && input.endsWith("/broadcast"))
            broadcasts.push(JSON.parse(String(init?.body)));
          return new Response(null, { status: 204 });
        },
      }),
    } as unknown as CloudflareBindings["REALTIME"];
    try {
      assert.equal((await connect(ticket)).status, 204);
      const deleted = await request(`/api/devices/${device.id}`, {
        method: "DELETE",
        headers: { authorization: `Bearer ${context.accessToken}` },
      });
      assert.equal(deleted.status, 200);
      assert.deepEqual(broadcasts, [
        {
          type: "device-logout",
          userId: device.user_id,
          devices: [
            { identifier: deviceIdentifier, stamp: device.session_stamp },
          ],
        },
      ]);
      assert.equal((await connect(ticket)).status, 401);
      assert.equal((await connect(unaffectedTicket)).status, 204);
    } finally {
      context.bindings.REALTIME = originalRealtime;
    }
  });

  test("enforces Turnstile on password login when configured", async () => {
    const turnstileBindings = context.bindings;
    turnstileBindings.TURNSTILE_SECRET_KEY = "turnstile-test-secret";
    turnstileBindings.TURNSTILE_SITE_KEY = "turnstile-test-site-key";
    const originalFetch = globalThis.fetch;
    try {
      const config = await request("/api/config");
      const configBody = await config.json<{
        turnstile: { enabled: boolean; siteKey: string | null };
      }>();
      assert.deepEqual(configBody.turnstile, {
        enabled: true,
        siteKey: "turnstile-test-site-key",
      });
      assert.equal(
        JSON.stringify(configBody).includes("turnstile-test-secret"),
        false,
      );

      const form = new URLSearchParams({
        grant_type: "password",
        username: EMAIL,
        password: MASTER_PASSWORD_HASH,
        deviceIdentifier: "turnstile-test-device",
        deviceName: "Turnstile Test Device",
        deviceType: "14",
      });
      const missing = await request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: form,
      });
      assert.equal(missing.status, 400);
      assert.equal(
        (await missing.json<{ error: string }>()).error,
        "CaptchaRequired",
      );

      globalThis.fetch = async (_input, init) => {
        const submitted = init?.body as FormData;
        assert.equal(submitted.get("secret"), "turnstile-test-secret");
        assert.equal(submitted.get("response"), "valid-turnstile-token");
        return Response.json({ success: true, action: "login" });
      };
      form.set("captchaResponse", "valid-turnstile-token");
      const accepted = await request("/identity/connect/token", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "CF-Connecting-IP": "203.0.113.10",
        },
        body: form,
      });
      assert.equal(accepted.status, 200, await accepted.clone().text());
    } finally {
      globalThis.fetch = originalFetch;
      delete turnstileBindings.TURNSTILE_SECRET_KEY;
      delete turnstileBindings.TURNSTILE_SITE_KEY;
    }
  });

  test("enforces the register Turnstile action on account registration", async () => {
    const turnstileBindings = context.bindings;
    turnstileBindings.TURNSTILE_SECRET_KEY = "turnstile-test-secret";
    const originalFetch = globalThis.fetch;
    const payload = {
      email: "turnstile-registration@example.com",
      masterPasswordHash: MASTER_PASSWORD_HASH,
      key: "encrypted-key",
      kdf: 0,
      kdfIterations: 600_000,
    };
    try {
      const missing = await request("/api/edgewarden/accounts/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      assert.equal(missing.status, 400);

      globalThis.fetch = async () =>
        Response.json({ success: true, action: "login" });
      const wrongAction = await request("/api/edgewarden/accounts/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ...payload, captchaResponse: "login-token" }),
      });
      assert.equal(wrongAction.status, 400);

      globalThis.fetch = async () =>
        Response.json({ success: true, action: "register" });
      const accepted = await request("/api/edgewarden/accounts/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ...payload, captchaResponse: "register-token" }),
      });
      assert.equal(accepted.status, 204, await accepted.clone().text());
    } finally {
      globalThis.fetch = originalFetch;
      delete turnstileBindings.TURNSTILE_SECRET_KEY;
    }
  });
}
