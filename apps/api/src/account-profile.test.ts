import { afterAll, beforeAll, expect, test, vi } from "vitest";
import { D1Dialect } from "./services/db/d1-dialect";
import {
  type ApiTestHarness,
  createApiTestHarness,
  expectJson,
} from "./test-support/api-harness";
import { createBackupRestoreFixture } from "./test-support/backup-restore-fixture";

type Profile = { name: string | null; masterPasswordHint: string | null };
const fixturePasswordHash = "profile-fixture-password";

let harness: ApiTestHarness;
beforeAll(async () => {
  harness = await createApiTestHarness({
    adminPassword: "profile-bootstrap-fixture",
    jwtSecret: "profile-jwt-test-secret-at-least-32",
    dataEncryptionSecret: "profile-encryption-test-secret-at-least-32",
  });
});
afterAll(async () => harness?.dispose());

async function fixture() {
  const account = await createBackupRestoreFixture({
    database: harness.database,
    request: harness.request,
    masterPasswordHash: fixturePasswordHash,
  });
  const client = harness.authenticated(account.accessToken);
  return {
    account,
    put: (body: object, endpoint = "profile") =>
      client.json(`/api/accounts/${endpoint}`, body, { method: "PUT" }),
    post: (body: object, endpoint: "password" | "kdf") =>
      client.json(`/api/accounts/${endpoint}`, body),
    revision: async () =>
      expectJson<number>(await client.request("/api/accounts/revision-date")),
  };
}

test("updates an unnamed account and clears nullable profile fields independently", async () => {
  const { put } = await fixture();
  const named = await expectJson<Profile>(
    await put({ name: "Locker", masterPasswordHint: "" }),
  );
  expect(named).toMatchObject({ name: "Locker", masterPasswordHint: "" });
  const changed = await expectJson<Profile>(
    await put({ masterPasswordHint: "fixture hint" }),
  );
  expect(changed).toMatchObject({
    name: "Locker",
    masterPasswordHint: "fixture hint",
  });
  const cleared = await expectJson<Profile>(
    await put({ masterPasswordHint: null }),
  );
  expect(cleared).toMatchObject({ name: "Locker", masterPasswordHint: null });
  expect(await expectJson<Profile>(await put({ name: null }))).toMatchObject({
    name: null,
    masterPasswordHint: null,
  });
});

test.each([
  { format: "legacy", hint: null, expected: null },
  { format: "legacy", hint: undefined, expected: null },
  { format: "modern", hint: null, expected: null },
  { format: "modern", hint: undefined, expected: null },
  { format: "modern", hint: "Replacement hint", expected: "Replacement hint" },
] as const)(
  "changes the master password with the $format payload and hint $hint",
  async ({ format, hint, expected }) => {
    const { account, put, post } = await fixture();
    expect(
      (await put({ masterPasswordHint: "Old password hint" })).status,
    ).toBe(200);
    const email = `backup-restore-${account.userId}@example.com`;
    const kdf = { kdfType: 0, iterations: 600_000 };
    const key = "2.YQ==|Yg==|Yw==";
    const newHash = "new-profile-fixture-password";
    const body =
      format === "legacy"
        ? { newMasterPasswordHash: newHash, key }
        : {
            authenticationData: {
              kdf,
              salt: email,
              masterPasswordAuthenticationHash: newHash,
            },
            unlockData: { kdf, salt: email, masterKeyWrappedUserKey: key },
          };
    const changed = await post(
      {
        ...body,
        masterPasswordHash: fixturePasswordHash,
        masterPasswordHint: hint,
      },
      "password",
    );
    expect(changed.status, await changed.text()).toBe(200);
    const login = await harness.request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: email,
        password: newHash,
        deviceIdentifier: `backup-${account.userId}`,
        deviceName: "Password hint test",
        deviceType: "0",
      }),
    });
    const { access_token: token } = await expectJson<{ access_token: string }>(
      login,
    );
    const profile = await expectJson<Profile>(
      await harness.authenticated(token).request("/api/accounts/profile"),
    );
    expect(profile.masterPasswordHint).toBe(expected);
  },
);

test("changing the KDF preserves a password hint saved while the request is in progress", async () => {
  const { account, put, post } = await fixture();
  expect((await put({ masterPasswordHint: "Old password hint" })).status).toBe(
    200,
  );
  await harness.database
    .prepare("UPDATE users SET updated_at = updated_at + 60 WHERE id = ?")
    .bind(account.userId)
    .run();
  const profile = () =>
    harness.database
      .prepare(
        "SELECT master_password_hint, updated_at FROM users WHERE id = ?",
      )
      .bind(account.userId)
      .first<{ master_password_hint: string | null; updated_at: number }>();
  let profileUpdatedAt = 0;
  const batch = D1Dialect.prototype.batch;
  const updateFirst = vi
    .spyOn(D1Dialect.prototype, "batch")
    .mockImplementationOnce(async function (this: D1Dialect, queries) {
      expect(
        (await put({ masterPasswordHint: "Latest password hint" })).status,
      ).toBe(200);
      profileUpdatedAt = (await profile())?.updated_at ?? 0;
      return batch.call(this, queries);
    });
  const kdf = { kdfType: 1, iterations: 4, memory: 32, parallelism: 2 };
  const salt = `backup-restore-${account.userId}@example.com`;
  try {
    const response = await post(
      {
        masterPasswordHash: fixturePasswordHash,
        authenticationData: {
          kdf,
          salt,
          masterPasswordAuthenticationHash: "argon2-fixture-hash",
        },
        unlockData: { kdf, salt, masterKeyWrappedUserKey: "2.YQ==|Yg==|Yw==" },
      },
      "kdf",
    );
    expect(response.status, await response.text()).toBe(200);
    const saved = await profile();
    expect(saved?.master_password_hint).toBe("Latest password hint");
    expect(profileUpdatedAt).toBeGreaterThan(0);
    expect(saved?.updated_at).toBeGreaterThan(profileUpdatedAt);
  } finally {
    updateFirst.mockRestore();
  }
});

test("a conflicting profile write does not advance the account revision a second time", async () => {
  const { account, put, revision } = await fixture();
  await harness.database
    .prepare(
      "UPDATE users SET name = ?, updated_at = updated_at + 60 WHERE id = ?",
    )
    .bind("Starting name", account.userId)
    .run();
  const before = await revision();
  let winningRevision: number | undefined;
  const executeBatch = D1Dialect.prototype.batch;
  const updateFirst = vi
    .spyOn(D1Dialect.prototype, "batch")
    .mockImplementationOnce(async function (this: D1Dialect, queries) {
      expect((await put({ name: "Winning name" })).status).toBe(200);
      winningRevision = await revision();
      return executeBatch.call(this, queries);
    });
  try {
    const stale = await put({ name: "Stale name" });
    expect(stale.status).toBe(409);
    expect(winningRevision).toBeGreaterThan(before);
    expect(await revision()).toBe(winningRevision);
  } finally {
    updateFirst.mockRestore();
  }
});

test.each([
  { endpoint: "profile", body: { name: "Name from removed device" } },
  { endpoint: "avatar", body: { avatarColor: "#445566" } },
])(
  "a revoked device cannot change $endpoint or its sync revision",
  async ({ endpoint, body }) => {
    const { account, put } = await fixture();
    await harness.database
      .prepare("UPDATE users SET name = ? WHERE id = ?")
      .bind("Starting name", account.userId)
      .run();
    const snapshot = () =>
      harness.database
        .prepare(`SELECT name, avatar_color, revision_date FROM users
        LEFT JOIN user_revisions ON user_revisions.user_id = users.id WHERE users.id = ?`)
        .bind(account.userId)
        .first();
    const before = await snapshot();
    const executeBatch = D1Dialect.prototype.batch;
    const revokeDevice = vi
      .spyOn(D1Dialect.prototype, "batch")
      .mockImplementationOnce(async function (this: D1Dialect, queries) {
        await harness.database
          .prepare("DELETE FROM devices WHERE user_id = ?")
          .bind(account.userId)
          .run();
        return executeBatch.call(this, queries);
      });
    try {
      expect((await put(body, endpoint)).status).toBe(401);
      expect(await snapshot()).toEqual(before);
    } finally {
      revokeDevice.mockRestore();
    }
  },
);
