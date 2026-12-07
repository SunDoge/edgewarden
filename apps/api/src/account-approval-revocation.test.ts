import { afterAll, beforeAll, expect, test, vi } from "vitest";
import { encryptCredential } from "./services/credential-protection";
import { D1Dialect } from "./services/db/d1-dialect";
import {
  type ApiTestHarness,
  createApiTestHarness,
  expectJson,
} from "./test-support/api-harness";
import { createBackupRestoreFixture } from "./test-support/backup-restore-fixture";

const masterPasswordHash = "approval-revocation-fixture-password";
const encryptionSecret = "approval-revocation-fixture-encryption";
const recoveryCode = "A1B2C3D4E5F60718";

let harness: ApiTestHarness;
beforeAll(async () => {
  harness = await createApiTestHarness({
    adminPassword: "approval-revocation-fixture-admin",
    jwtSecret: "approval-revocation-fixture-signing-key",
    dataEncryptionSecret: encryptionSecret,
  });
});
afterAll(async () => harness?.dispose());

test.each([
  ["recovery form", 204],
  ["recovery grant", 200],
  ["approved login recovery", 200],
  ["expired approval during recovery", 400],
  ["password change", 200],
  ["KDF change", 200],
] as const)(
  "invalidates outstanding device approvals after %s",
  async (operation, expectedStatus) => {
    const account = await createBackupRestoreFixture({
      database: harness.database,
      request: harness.request,
      masterPasswordHash,
    });
    const client = harness.authenticated(account.accessToken);
    const email = `backup-restore-${account.userId}@example.com`;
    const isRecovery = operation.includes("recovery");
    if (isRecovery) {
      const [totp, recovery] = await Promise.all([
        encryptCredential("JBSWY3DPEHPK3PXP", encryptionSecret, "totp-secret"),
        encryptCredential(recoveryCode, encryptionSecret, "totp-recovery"),
      ]);
      await harness.database
        .prepare(
          "UPDATE users SET totp_secret = ?, totp_recovery_code = ? WHERE id = ?",
        )
        .bind(totp, recovery, account.userId)
        .run();
    }
    const approval = async (approved: boolean) => {
      const identifier = crypto.randomUUID();
      const code = crypto.randomUUID().replaceAll("-", "").slice(0, 25);
      const { id } = await expectJson<{ id: string }>(
        await harness.json("/api/auth-requests", {
          email,
          accessCode: code,
          deviceIdentifier: identifier,
          deviceType: 14,
          publicKey: "fixture-public-key",
        }),
      );
      if (approved) {
        expect(
          (
            await client.json(
              `/api/auth-requests/${id}`,
              {
                requestApproved: true,
                deviceIdentifier: `backup-${account.userId}`,
                key: "fixture-encrypted-key",
              },
              { method: "PUT" },
            )
          ).status,
        ).toBe(200);
      }
      return { id, code, identifier };
    };
    const pending = await approval(false);
    const other = await approval(true);
    const chosen = await approval(true);
    const poll = ({ id, code }: typeof chosen) =>
      harness.request(
        `/api/auth-requests/${id}/response?${new URLSearchParams({ code })}`,
      );
    expect((await poll(other)).status).toBe(200);

    const login = (fields: Record<string, string>) =>
      harness.request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "password",
          username: email,
          password: masterPasswordHash,
          deviceIdentifier: crypto.randomUUID(),
          deviceName: "Recovery fixture",
          deviceType: "14",
          ...fields,
        }),
      });
    const recoveryFactor = {
      twoFactorProvider: "8",
      twoFactorToken: recoveryCode,
    };
    const approvedLogin = (
      request: typeof chosen,
      fields: Record<string, string> = {},
    ) =>
      login({
        password: request.code,
        authRequest: request.id,
        deviceIdentifier: request.identifier,
        ...fields,
      });
    const nextHash = "replacement-fixture-password";
    const kdf = { kdfType: 1, iterations: 4, memory: 32, parallelism: 2 };
    const actions = {
      "recovery form": () =>
        harness.json("/identity/accounts/recover-2fa", {
          email,
          masterPasswordHash,
          recoveryCode,
        }),
      "recovery grant": () => login(recoveryFactor),
      "approved login recovery": () => approvedLogin(chosen, recoveryFactor),
      "expired approval during recovery": () =>
        approvedLogin(chosen, recoveryFactor),
      "password change": () =>
        client.json("/api/accounts/password", {
          masterPasswordHash,
          newMasterPasswordHash: nextHash,
          key: "fixture-wrapped-key",
        }),
      "KDF change": () =>
        client.json("/api/accounts/kdf", {
          masterPasswordHash,
          authenticationData: {
            kdf,
            salt: email,
            masterPasswordAuthenticationHash: nextHash,
          },
          unlockData: {
            kdf,
            salt: email,
            masterKeyWrappedUserKey: "2.YQ==|Yg==|Yw==",
          },
        }),
    };
    if (operation === "expired approval during recovery") {
      const batch = D1Dialect.prototype.batch;
      const spy = vi
        .spyOn(D1Dialect.prototype, "batch")
        .mockImplementationOnce(async function (this: D1Dialect, queries) {
          await harness.database
            .prepare("UPDATE auth_requests SET creation_date = 1 WHERE id = ?")
            .bind(chosen.id)
            .run();
          return batch.call(this, queries);
        });
      try {
        expect((await actions[operation]()).status).toBe(expectedStatus);
        expect((await poll(other)).status).toBe(200);
        expect((await client.request("/api/accounts/profile")).status).toBe(
          200,
        );
        expect((await login(recoveryFactor)).status).toBe(200);
      } finally {
        spy.mockRestore();
      }
      return;
    }
    const response = await actions[operation]();
    expect(response.status, await response.clone().text()).toBe(expectedStatus);
    expect((await poll(pending)).status).toBe(404);
    expect((await poll(other)).status).toBe(404);
    expect((await poll(chosen)).status).toBe(404);
    expect((await approvedLogin(other)).status).toBe(400);
    expect((await approvedLogin(chosen, recoveryFactor)).status).toBe(400);
    expect(
      (await login({ password: isRecovery ? masterPasswordHash : nextHash }))
        .status,
    ).toBe(200);
  },
);
