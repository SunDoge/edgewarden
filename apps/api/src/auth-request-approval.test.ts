import { afterAll, afterEach, beforeAll, expect, test, vi } from "vitest";
import { hashCredential } from "./services/credential-protection";
import { D1Dialect } from "./services/db/d1-dialect";
import * as realtime from "./services/realtime";
import {
  type ApiTestHarness,
  createApiTestHarness,
  expectJson,
} from "./test-support/api-harness";
import { createBackupRestoreFixture } from "./test-support/backup-restore-fixture";

let h: ApiTestHarness;

beforeAll(async () => {
  h = await createApiTestHarness({
    adminPassword: "approval-bootstrap",
    jwtSecret: "approval-test-secret-at-least-thirty-two-characters",
    dataEncryptionSecret:
      "approval-encryption-test-secret-at-least-thirty-two-characters",
  });
});
afterEach(() => vi.restoreAllMocks());
afterAll(async () => {
  await h?.dispose();
});

test.each([
  { decision: "approval", revoke: "session", approved: true },
  { decision: "approval", revoke: "responding device", approved: true },
  { decision: "rejection", revoke: "session", approved: false },
])(
  "rejects $decision if the $revoke is revoked before the update",
  async ({ revoke, approved }) => {
    const account = await createBackupRestoreFixture({
      database: h.database,
      request: h.request,
      masterPasswordHash: "approval-fixture-password",
    });
    const client = h.authenticated(account.accessToken);
    const sessionDevice = `backup-${account.userId}`;
    const respondingDevice = crypto.randomUUID();
    const responder = await expectJson<{ id: string }>(
      await client.json("/api/devices", {
        identifier: respondingDevice,
        type: 9,
        name: "Other registered browser",
      }),
    );
    const pending = await expectJson<{ id: string }>(
      await h.json("/api/auth-requests", {
        email: `backup-restore-${account.userId}@example.com`,
        deviceIdentifier: crypto.randomUUID(),
        deviceType: 9,
        accessCode: crypto.randomUUID().slice(0, 25),
        publicKey: "test-request-public-key",
        type: 0,
      }),
    );
    const read = () =>
      h.database
        .prepare(
          "SELECT approved, response_device_identifier, response_date, key, master_password_hash FROM auth_requests WHERE id=?",
        )
        .bind(pending.id)
        .first();
    const before = await read();
    const broadcast = vi.spyOn(realtime, "publishAuthRequestApproval");
    const executeBatch = D1Dialect.prototype.batch;
    let revoked = false;
    vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
      this: D1Dialect,
      queries,
    ) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (!revoked && statement?.sql.startsWith('update "auth_requests"')) {
        revoked = true;
        if (revoke === "session") {
          await h.database
            .prepare(
              "UPDATE devices SET session_stamp=? WHERE user_id=? AND device_identifier=?",
            )
            .bind(crypto.randomUUID(), account.userId, sessionDevice)
            .run();
        } else {
          await h.database
            .prepare("DELETE FROM devices WHERE id=?")
            .bind(responder.id)
            .run();
        }
      }
      return executeBatch.call(this, queries);
    });

    const response = await client.json(
      `/api/auth-requests/${pending.id}`,
      {
        requestApproved: approved,
        deviceIdentifier: respondingDevice,
        key: approved ? "encrypted-user-key" : null,
        masterPasswordHash: approved ? "encrypted-password-proof" : null,
      },
      { method: "PUT" },
    );
    expect(revoked).toBe(true);
    expect(response.status, await response.text()).toBe(409);
    expect(await read()).toEqual(before);
    expect(broadcast).not.toHaveBeenCalled();
  },
);

async function deviceUnlockFixture() {
  const password = "device-unlock-fixture-password";
  const account = await createBackupRestoreFixture({
    database: h.database,
    request: h.request,
    masterPasswordHash: password,
  });
  const requester = h.authenticated(account.accessToken);
  const deviceIdentifier = crypto.randomUUID();
  const response = await h.request("/identity/connect/token", {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "password",
      username: `backup-restore-${account.userId}@example.com`,
      password,
      deviceIdentifier,
      deviceType: "9",
      deviceName: "Approval browser",
    }),
  });
  const { access_token } = await expectJson<{ access_token: string }>(response);
  const approver = h.authenticated(access_token);
  const basePath = "/api/edgewarden/unlock-requests";
  const { id } = await expectJson<{ id: string }>(
    await requester.json(basePath, { publicKey: "fixture-public-key" }),
    201,
  );
  const redeem = (client = requester) =>
    client.request(`${basePath}/${id}/redeem`, { method: "POST" });
  const approve = (client = approver, device = deviceIdentifier) =>
    client.json(
      `/api/auth-requests/${id}`,
      {
        requestApproved: true,
        deviceIdentifier: device,
        key: "4.Zml4dHVyZQ==",
      },
      { method: "PUT" },
    );
  return { account, id, requester, approver, redeem, approve, basePath };
}

test("only the original session can redeem a device unlock approval once", async () => {
  const { id, account, requester, approver, redeem, approve } =
    await deviceUnlockFixture();
  expect(await expectJson(await redeem())).toEqual({ status: "pending" });
  expect(
    await expectJson(await requester.request("/api/auth-requests/pending")),
  ).toMatchObject({ data: [] });
  expect(
    await expectJson(await approver.request("/api/auth-requests/pending")),
  ).toMatchObject({
    data: [{ id, purpose: "unlock", key: null }],
  });
  expect((await approve(requester, `backup-${account.userId}`)).status).toBe(
    403,
  );
  expect((await redeem(approver)).status).toBe(404);
  expect(await expectJson(await approve())).toMatchObject({
    key: null,
    purpose: "unlock",
  });
  // Even a matching code from the legacy login flow cannot fetch this key.
  await h.database
    .prepare("UPDATE auth_requests SET access_code_hash = ? WHERE id = ?")
    .bind(await hashCredential("fixture"), id)
    .run();
  expect(
    (await h.request(`/api/auth-requests/${id}/response?code=fixture`)).status,
  ).toBe(404);
  expect(
    await expectJson(await approver.request(`/api/auth-requests/${id}`)),
  ).toMatchObject({ key: null });
  const responses = await Promise.all([redeem(), redeem()]);
  expect(responses.map(({ status }) => status).sort()).toEqual([200, 404]);
  const success = responses.find(({ status }) => status === 200)!;
  expect(await expectJson(success)).toEqual({
    status: "approved",
    key: "4.Zml4dHVyZQ==",
    masterKey: false,
  });
  expect(success.headers.get("set-cookie")).toBeNull();
  expect((await requester.request("/api/sync")).status).toBe(200);
});

test.each(["expired", "cancelled", "revoked", "rotated"] as const)(
  "a %s device unlock request cannot be redeemed",
  async (condition) => {
    const { id, account, requester, redeem, approve, basePath } =
      await deviceUnlockFixture();
    expect((await approve()).status).toBe(200);
    if (condition === "expired") {
      await h.database
        .prepare(
          "UPDATE auth_requests SET creation_date = creation_date - 121 WHERE id = ?",
        )
        .bind(id)
        .run();
    } else if (condition === "cancelled") {
      expect(
        (await requester.request(`${basePath}/${id}`, { method: "DELETE" }))
          .status,
      ).toBe(204);
    } else if (condition === "revoked") {
      await h.database
        .prepare(
          "DELETE FROM devices WHERE user_id = ? AND device_identifier = ?",
        )
        .bind(account.userId, `backup-${account.userId}`)
        .run();
    } else {
      await h.database
        .prepare("UPDATE users SET account_key_rotation_id = ? WHERE id = ?")
        .bind(crypto.randomUUID(), account.userId)
        .run();
    }
    expect((await redeem()).status).toBe(condition === "revoked" ? 401 : 404);
  },
);

test("rejects approval after the requesting device session was revoked", async () => {
  const { account, approve } = await deviceUnlockFixture();
  await h.database
    .prepare("DELETE FROM devices WHERE user_id = ? AND device_identifier = ?")
    .bind(account.userId, `backup-${account.userId}`)
    .run();
  expect((await approve()).status).toBe(409);
});
