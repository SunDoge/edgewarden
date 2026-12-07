import { afterAll, afterEach, beforeAll, expect, test, vi } from "vitest";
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
