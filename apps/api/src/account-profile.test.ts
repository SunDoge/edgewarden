import { afterAll, beforeAll, expect, test, vi } from "vitest";
import { D1Dialect } from "./services/db/d1-dialect";
import {
  type ApiTestHarness,
  createApiTestHarness,
  expectJson,
} from "./test-support/api-harness";
import { createBackupRestoreFixture } from "./test-support/backup-restore-fixture";

type Profile = { name: string | null; masterPasswordHint: string | null };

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
    masterPasswordHash: "profile-fixture-password",
  });
  const client = harness.authenticated(account.accessToken);
  return {
    account,
    put: (body: object, endpoint = "profile") =>
      client.json(`/api/accounts/${endpoint}`, body, { method: "PUT" }),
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
